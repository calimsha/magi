# Code Audit — Rust

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: Rust's ownership model removes the memory-corruption classes of the C/C++ audit
(`lang-c-cpp.md`); spend the budget on the places it does *not* protect: explicit `unsafe`, the dependency
supply chain, panics-as-DoS, and the logic bugs every language has.

## Entry points

| Framework | Declaration to grep | Modelled by stock CodeQL |
|---|---|---|
| axum | `.route(`, `Router::new`, handlers as async fns | partly |
| actix-web | `#[post(...)]`-style macros, `.service(`, `web::resource` | partly |
| rocket | `#[get(...)]`-style route macros | no |
| warp | `warp::path(...).and(...)` filter chains | no |
| hyper / tonic (gRPC) | `#[tonic::async_trait]` service impls, `hyper::server::make_service_fn` | partly |
| lambda-runtime | `#[lambda_http(...)]` | no |

Sources: extractor parameters (`Json<T>`, `Path<T>`, `Query<T>` — note the extraction
*mapping* is the source, not just the raw body), `axum::extract::multipart`, header maps,
gRPC request messages, and `std::env::args`/`env::var` where influenced. Rocket and
actix derive path/query params through their own deserializers: a `#[derive(Deserialize)]`
struct with unexpected fields (serde ignoring `deny_unknown_fields` is the default) is the
mass-assignment question — audit the *struct*, not the call site.

## Sink catalogue

**Command** — `std::process::Command` (no shell by default, so classic injection needs
`sh -c`/`bash -c` with a built string, or a Windows batch target: see the spine); `shell-words` misuse on strings that were never
shell-safe. Argument injection remains: a value beginning with `-` is a flag. Grep
`Command::new` with a non-literal first argument.
→ `web-injection-other`

**SQL** — every string-built query: `format!` into `query(`, `sqlx::raw_sql`/`query` with
interpolation, `diesel`'s `sql_query` with a built string. Parameter binding
(`query!`/`.bind()`) is safe; the finding is always the interpolation — including
`sqlx::query(&format!(...))` behind a helper.
→ `web-injection-sqli`

**Template / XSS** — `askama`/`tera`/`handlebars-rust`: askama is compile-time and escapes
by type; tera/handlebars escape HTML output by default — the finding is `|safe`-class
filters and `minijinja`'s auto-escape depending on template suffix. Also `maud`/raw
`write!` into an HTML response.
→ `web-xss`

**SSRF** — `reqwest::get`/`Client::get` with caller-supplied URLs. reqwest follows
redirects by default: an allowlist checked before the request does not survive a 302
unless `redirect::Policy::custom` rejects it.
→ `web-injection-ssrf`

**Path traversal** — `std::fs::read`/`File::open`/`fs::canonicalize` with joined input:
`PathBuf::join` with an absolute attacker component *replaces* the base entirely
(`PathBuf::from("/base").join("/etc/passwd") == "/etc/passwd"`). `canonicalize().starts_with(base)` is the correct containment check;
compare components, not prefix strings (`/base-evil` starts with `/base` as a string).
→ `web-authz`

**Deserialization** — serde into `enum` without `#[serde(deny_unknown_fields)]` /
untagged enums (error-driven probing oracles); `serde_yaml` is
no longer maintained (`0.9.34+deprecated`), so on
untrusted input it is a dependency lead, not a bug by itself; `bincode` on untrusted input assumes a trusted
format (unchecked enum indices → out-of-bounds variants in some versions); **never**
`serde_pickle`/`postcard` on attacker bytes where a text format will do.
→ `web-injection-deserialization`, `web-injection-other`

**FFI / unsafe** — see the inventory below. `from_utf8_unchecked`, `set_len` on attacker
sizes, `transmute`, slice casts (`slice::from_raw_parts`): any of these reachable from
input handling converts the audit back into a C audit for that function.

**Panic-as-DoS** — the Rust-specific class: `unwrap`/`expect`/index-out-of-bounds/
arithmetic-overflow (debug builds panic; **release builds wrap silently** — check the
profile in `Cargo.toml` before claiming either behavior) reachable from request
parsing is a remote DoS. Grep `unwrap()` in the request path (especially after
`FromStr`/parse calls) and treat each hit as a crash candidate; a fuzzer over the input
parser finds the reachable ones fastest (`binary-methodology` dynamic-analysis
discipline applies: don't hand-audit panic reachability the fuzzer settles).
→ `web-business-logic` (resource-exhaustion framing)

**Authorization** — an extractor in the handler's parameters that only an authenticated
request yields (`AuthUser`, `CurrentUser`, `Claims`, `Identity`), and the handlers that
take none; a `.layer(...)`, `.route_layer(...)` or `.wrap(...)` of an auth middleware, and
the routes added after it or outside its router; the `StatusCode::UNAUTHORIZED`/
`FORBIDDEN` a refusal returns. `gate_census` counts these per entry-point file
(`skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`).
→ `web-authz`

## `unsafe` inventory — review order

1. Grep `unsafe` blocks and `#[unsafe(no_mangle)]`/`unsafe fn`: each block gets a
   one-line justification in the notes — an unjustified `unsafe` near input handling is
   a finding candidate on its own.
2. `unsafe impl Send/Sync` on types holding non-atomic shared state → data races the
   compiler was promised away.
3. FFI boundaries (`extern "C"`, crates like `rusqlite`'s pointer callbacks): who owns
   the memory, who frees it, what lifetime the borrow checker cannot see.
4. Vendored C/C++ in `build.rs`/`native/`: the audit is now a C audit
   (`lang-c-cpp.md`) for those files — say so and time-box it.
5. `env::set_var`/`remove_var`: unsound in a multi-threaded program outside Windows, since
   other threads and the standard library read the environment. The 2024 edition requires
   `unsafe`; older editions compile it without, so grep it by name. Children take variables
   through `Command::env`.

## Ecosystem and supply chain

- `Cargo.lock` is the dependency ground truth: `cargo audit` (RustSec advisories) against
  the lockfile; `cargo supply-chain`/`cargo deny` for license and source provenance. A
  vulnerable transitive crate is a finding of the same class as any other dependency
  issue (`skill_ref('code-audit-methodology', 'secrets-history')` for the repo-history
  sweep, `skill_ref('code-audit-methodology', 'intake-provenance')` for the intake question).
- Proc-macro crates run at *build time* with full host privileges — a build-dependency
  is code execution on the build machine, not on the target. Treat `build-dependencies`
  with the same weight as `dependencies`.
- The `std::process`/network capability of any dependency is one `cargo tree` away; a
  crate doing I/O it has no business doing is the supply-chain signal
  (`llm-testing-supply-chain` methodology applies beyond LLM targets).

## Analysers

`cargo clippy` (lints, some security-relevant groups), `cargo audit` (RustSec),
semgrep (Rust rules: growing, weaker coverage than the Java/JS sets — verify the ruleset
loaded with a known-positive before trusting a zero, per the calibration rule),
CodeQL (Rust support via the `codeql-rust` extractor; the same calibration caveat applies). `cargo geiger` for the `unsafe`
count surface. None of these model the authorization/business-logic classes — that stays
manual, via the entrypoint inventory (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`,
`skill_ref('code-audit-methodology', 'entrypoints-async-operational')` for the async/tokio side, where a
`Mutex` held across an `.await` is a self-DoS worth checking alongside the vulns).

## Next steps

- A clippy/semgrep/CodeQL result set to shortlist → `skill_ref('code-audit-methodology', 'taint-triage')`
- Routes declared by an in-house or macro-based framework, or an analyser that returns zero on the stack → `skill_ref('code-audit-methodology', 'framework-modeling')`
- Proving an `unsafe`, panic or path finding on a local instance, where one is called for → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- A tonic/gRPC method or WebSocket handler as the entry point → `skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`
- Fuzzing the parser behind a panic candidate (`cargo fuzz` is not provisioned: check, else say review-only) → `references/lang-c-cpp.md`, "Fuzzing first"
- `jsonwebtoken`/`ring`/`rustls` verification settings, `DefaultBodyLimit`, unbounded channels, `Mutex` across `.await` → `skill_ref('code-audit-methodology', 'crypto-token-validation')`, `skill_ref('code-audit-methodology', 'resource-exhaustion')`, `skill_ref('code-audit-methodology', 'concurrency-races')`
- Exploitation of a confirmed sink → the class skill named under its Sink catalogue entry
