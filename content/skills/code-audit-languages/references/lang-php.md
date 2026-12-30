
# Code Audit — PHP

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: PHP has no CodeQL extractor; the analysis is semgrep plus reading, so the entry-point
inventory and mechanism map are the only structure you get.

## Entry points

| Framework | Declaration to grep |
|---|---|
| Laravel | `routes/*.php` (`Route::get/post/...`), controller methods, `Request` injection |
| Symfony | `#[Route]` attributes / `@Route` annotations, `config/routes.yaml`, controllers |
| WordPress | `add_action`/`add_filter` (esp. `wp_ajax_*`, `wp_ajax_nopriv_*`), REST `register_rest_route`, shortcodes |
| Drupal | `*.routing.yml`, controller classes, hooks |
| CodeIgniter / CakePHP / Slim | routes config, controller conventions |
| **No framework** | every `.php` file reachable under the web root **is** an entry point |

On a classic PHP application the route table is the filesystem: enumerate every web-reachable `.php` as a
handler, separating files that expect to be included from those that expect to be requested (an
"include-only" file with no guard at the top is directly requestable).

`wp_ajax_nopriv_*` deserves its own grep on any WordPress tree: the explicit "unauthenticated callers
welcome" registration.

WP-Cron hooks, console commands and queue workers are entry points with no request behind
them, and webhook receivers rest entirely on signature verification running before
anything with an effect — `skill_ref('code-audit-methodology', 'entrypoints-async-operational')`.

Superglobals are the sources: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`,
`$_SERVER` (partly — `HTTP_*`, `PATH_INFO`, `REQUEST_URI`, `HTTP_HOST` are
attacker-controlled), plus `php://input`.

## Sink catalogue

**Code execution** — `eval`, `assert` with a string argument (pre-8.0), `create_function`,
`preg_replace` with the `/e` modifier (pre-7.0),
`call_user_func`/`call_user_func_array` with a caller-supplied callable, `$$var`,
`$fn()` where `$fn` is user-controlled, `usort` with a caller-supplied comparator.
→ `web-injection-other`

**Command** — `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`,
backticks, `pcntl_exec`. `escapeshellarg` protects the argument but not the *flag*
position; `escapeshellcmd` is weaker than people assume.
→ `web-injection-other`

**File inclusion** — `include`, `include_once`, `require`, `require_once` with a
non-literal path. LFI escalates to RCE through
log poisoning, session files, `php://filter` chains, `data://`, uploads.
→ `web-injection-other` (LFI/RFI)

**Deserialization** — `unserialize` on anything attacker-controlled; a POP chain from
`__destruct`/`__wakeup`/`__toString` in the tree or its dependencies. Also `phar://` —
any filesystem function given a `phar://` path triggers metadata deserialization, which
turns `file_exists`, `filesize` and friends into deserialization sinks.
Laravel/Lumen `encrypt()`/`decrypt()` (`Crypt` facade, `Encrypter::decrypt`) serialise by
default, so `decrypt()` of a caller-supplied value (cookie, header, parameter, signed
URL payload) is an `unserialize` whose only gate is `APP_KEY`. Whoever holds the key
reaches the object-injection sink, before login when the endpoint is on the
pre-authentication list. Record it as a finding with a precondition (key disclosed: file
read, config disclosure, leaked `.env`), not as a dead end because the key is not in the
tree. Fix: `decryptString()`/`encryptString()`, or `decrypt($value, false)`. Check gadget
reachability on a local build of the versions `composer.lock` pins, not by trying chains on a
running target: `skill_ref('code-audit-methodology', 'dynamic-verification')`.
→ `web-injection-deserialization`

**SQL** — `mysqli_query`/`->query` with interpolation, `PDO::query`, `->exec`, and
`prepare()` where the *statement string* was interpolated before preparing (preparing an
already-concatenated string protects nothing). ORM `whereRaw`, `DB::raw`, `selectRaw`,
Doctrine DQL concatenation.
→ `web-injection-sqli`

**XSS** — `echo`/`print`/heredoc of unescaped input; `htmlspecialchars` with explicit
`ENT_COMPAT` or `ENT_NOQUOTES`, or with default flags before PHP 8.1, leaving
single-quoted attributes injectable; Blade `{!! !!}`, Twig `|raw`, Smarty `{$var nofilter}`.
→ `web-xss`

**Path traversal / upload** — `file_get_contents`, `fopen`, `readfile`, `unlink`,
`move_uploaded_file` with a caller-supplied name; extension checks done on
`$_FILES['name']` (attacker-controlled) rather than on the stored path; MIME checks that
trust `$_FILES['type']` (also attacker-controlled).
→ `web-authz`, and `web-xss` for upload-driven stored XSS

Upload handling end to end (name, type, limits, processing, serving; Laravel `store()` versus `storeAs()`,
the `image` rule and SVG): `skill_ref('code-audit-methodology', 'upload-pipelines')`.

**SSRF** — `file_get_contents` / `curl_exec` / `fopen` on a caller-supplied URL. PHP's
stream wrappers: `file://`, `http://`, `ftp://`, `phar://`,
`data://`, `expect://`.
→ `web-injection-ssrf`

**XXE** — `simplexml_load_string`, `DOMDocument::load*` with `LIBXML_NOENT`.
→ `web-injection-xml`

**Header / redirect** — `header("Location: " . $input)` (open redirect, and CRLF
injection on older PHP), `setcookie` with caller-controlled values.
→ `web-injection-http`

**Authorization** — plain PHP: a `$_SESSION` value tested at the top of the page, and
whether an include does it for every page; WordPress `current_user_can`,
`is_user_logged_in`, `check_ajax_referer`/`wp_verify_nonce` and a REST route's
`permission_callback`; Laravel `->middleware('auth')`, `Gate::allows`, `$this->authorize`,
`Auth::check`; Symfony `#[IsGranted]`, `denyAccessUnlessGranted`, `isGranted`. A nonce is
not a permission check. `gate_census` counts these per entry-point file
(`skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`).
→ `web-authz`

Laravel and Symfony are decision procedures, not name lists — route-to-middleware maps, Policies and
`FormRequest::authorize()`, signed URLs, `access_control` first-match order, voters and the decision
strategy: `skill_ref('code-audit-methodology', 'framework-checks')`. Session fixation, cookie settings and CSRF exemptions
(`$except`, `validateCsrfTokens`): `skill_ref('code-audit-methodology', 'session-csrf-review')`.

## PHP-specific footguns

**Type juggling.** `==` and `in_array`/`switch` without strict mode coerce. `"0e123" ==
"0e456"` is true because both are read as scientific-notation zero — which is the magic
hash attack against an `md5($password) == $stored` comparison. `"abc" == 0` was true
before PHP 8. Any authentication or token comparison using `==` rather than `===` (or
`hash_equals`) is a finding candidate.
→ `web-auth`

**Loose comparison against `null`/`false`.** `strpos($s, $needle) == false` is true when
the needle is at position 0 — an allowlist bypass.

**Variable variables and dynamic property access.** `$$name`, `$obj->$prop`,
`$class::$method()` turn a string parameter into control flow. `extract($_REQUEST)` and
`import_request_variables` create local variables from request keys wholesale.

**Mass assignment.** Laravel `$fillable`/`$guarded` — a model with `$guarded = []` binds
everything; Eloquent `->fill($request->all())` likewise.
→ `web-injection-other`

**Weak randomness.** `rand`, `mt_rand`, `uniqid` for tokens or password resets. `uniqid`
is a microsecond timestamp — predictable. Use `random_bytes`.
→ `web-session`, `web-crypto`

Token and signature verification (`firebase/php-jwt` `Key` objects, `hash_equals`, `openssl_verify` returning
`-1`/`false`), `APP_KEY`/`APP_SECRET` as forge capabilities: `skill_ref('code-audit-methodology', 'crypto-token-validation')`,
`skill_ref('code-audit-methodology', 'framework-secrets')`.

**`$_SERVER['HTTP_HOST']` trust.** Used to build password-reset links, it is
attacker-controlled and yields reset-link poisoning.
→ `web-injection-http` (Host header), `web-auth`

**Loose file-extension checks.** `.php` matching by `strpos`, double extensions, null
bytes on old PHP, `.phtml`/`.phar`/`.inc` being executable by server config.

**`register_globals`-era patterns** in old code: a variable used before assignment that
happens to be settable from the request.

## Analysers

- **`semgrep`** (installed) — the primary tool. `--config auto` covers a lot; write rules for the project's
  own patterns.
- **`grep`/`rg`** — sweep the sink list across the tree, then work back to the entry
  point by hand.
- Optional: `psalm` or `phpstan` at their highest levels find type-confusion and
  unreachable-guard bugs that semgrep misses; both need the project's autoloader to
  work. `progpilot` is an operator-provisioned PHP taint analyser: check
  `command -v progpilot`; if missing, hand back that prerequisite and continue
  Semgrep/manual review rather than installing it.
- **No CodeQL support.** Say so in the write-up rather than implying interprocedural
  coverage you did not have.

## Next steps

- Building a semgrep rule set for the project's own framework → `skill_ref('code-audit-methodology', 'framework-modeling')`
- Working a large `rg` sink sweep down to candidates → `skill_ref('code-audit-methodology', 'taint-triage')`
- Proving a candidate on a local instance, where one is called for → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- The entry point is a WP-Cron hook, a console command or a webhook receiver → `skill_ref('code-audit-methodology', 'entrypoints-async-operational')`
- Fail-open catches, `display_errors`, `APP_DEBUG`, Ignition → `skill_ref('code-audit-methodology', 'error-handling-logging')`; `post_max_size`, `get_or_create`-style races, queue workers → `skill_ref('code-audit-methodology', 'resource-exhaustion')`, `skill_ref('code-audit-methodology', 'concurrency-races')`
- POP chains and `phar://` exploitation → `web-injection-deserialization`; LFI→RCE → `web-injection-other`
