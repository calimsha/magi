
# Code Audit Session Management & CSRF — Lifecycle, Cookie Policy, Token Defences, per Framework

Scope/ROE and severity caveats: see `code-audit-methodology`.

The source-side half of `web-session`: what the server does at login, logout, privilege change
and on every state-changing request, and the **exemptions** where a framework default was switched off. Proof
takes two accounts (seeded ones on a local instance), where the spine puts it.

## Scope

- What credential does the browser attach?
- Session lifecycle at the code level: creation, fixation, logout, timeouts, storage, serializer, trust of session data
- Cookie policy per framework: the setting names to read
- CSRF: inventory, per-framework default and exemption table, token binding, the fail-open shapes
- Calibration, evidence, local proof, completion

## 1. What credential does the browser attach?

For each state-changing entry point from the census (`references/intake-provenance.md`), write one row:

| Entry point | Credential | Attached by the browser automatically? | CSRF defence | Cookie `SameSite` |
|---|---|---|---|---|
| `POST /account/email` | session cookie | yes | framework token | `Lax` |
| `POST /api/orders` | `Authorization: Bearer` from JS storage | no | n/a (XSS/storage question) | n/a |
| `POST /api/orders` | session cookie **and** bearer accepted | yes via the cookie | none found | unset |

A cookie-authenticated endpoint is in CSRF scope; a pure header-token endpoint is not, but an endpoint
that **also** accepts the cookie is. State-changing `GET` routes (grep route declarations for `GET`/`get`
handlers that reach write sinks: the gate census lists write sinks per entry-point file,
`references/authz-mechanism-mapping.md`) bypass every POST-only defence and are the first read.

## 2. Session lifecycle in code

Work the stages in order; each ends on a verdict with `file:line`.

**Creation.** The identifier comes from the framework's session layer, or from a CSPRNG
(`references/crypto-symmetric-tls.md`, randomness table). A hand-rolled
`session_id = md5(user + time)`, a counter, or a token derived from the username is a finding on sight.

**Fixation — is the identifier replaced at login and at privilege change?** The pre-login session id
must not survive authentication.

| Stack | Rotates for you | Read for |
|---|---|---|
| Django | `django.contrib.auth.login()` calls `cycle_key()` | a hand-set `request.session['_auth_user_id']`; a custom login view that never calls `login()` |
| Rails | no: call `reset_session` after sign-in (Devise does) | a hand-rolled `SessionsController#create` that sets `session[:user_id]` without it |
| Laravel | starter kits and Fortify regenerate; **a hand-written login does not** | `Auth::login`/`attempt` followed by no `$request->session()->regenerate()` |
| Symfony | `session_fixation_strategy` defaults to `migrate` | `none` in `security.yaml`; a custom authenticator |
| Spring Security | `sessionFixation()` migrates by default | `.sessionFixation().none()`; a custom filter that sets the `SecurityContext` itself |
| Express | Passport >= 0.6 `req.login()` regenerates the session | Passport < 0.6, `express-session` with a hand-set `req.session.user` and no `req.session.regenerate` |
| ASP.NET Core | cookie auth issues a new auth cookie on `SignInAsync` | authenticated state kept in `ISession` under the id issued before sign-in |

Also fixation by **injection**: a cookie writable from a sibling subdomain or an XSS, accepted because the
server issues no new id on login.

**Partial-authentication sessions.** The login flow stores the identity (`session['user_id']`) *before*
MFA, email confirmation or a password-reset step completes, and a protected page tests only
`session['user_id']`. Grep every **writer** of the identity key and list each writer's preconditions; a
writer that stores the key early is a bypass of every later gate (`references/authz-mechanism-mapping.md`,
"Gates that always pass"; `references/business-logic-invariants.md`, alternate paths to the same write).

**Logout and revocation.** Does logout delete the server-side record, or only clear the cookie (a stolen
cookie then still works)? Does a password change or a role removal end the other sessions? A
stateless cookie session (a JWT, a Flask/`cookie-session` payload) cannot be revoked before expiry: say
so, and state the lifetime.

**Timeouts.** Idle and absolute expiry configured (`SESSION_COOKIE_AGE`, `session.lifetime`,
`server.servlet.session.timeout`, `ExpireTimeSpan`, `cookie.maxAge`); `SESSION_EXPIRE_AT_BROWSER_CLOSE`
is not an expiry. Concurrent-session limits matter only if the brief says so.

**Storage.** `MemoryStore` in production (and its logging warning), file sessions in a world-readable
temp directory, a cookie store holding sensitive data (Flask's default session and `cookie-session` are
**signed, not encrypted**: the user reads the contents; Django's `signed_cookies` backend is the same, while
Rails' cookie store is encrypted), a Redis/database store reachable by other tenants.

**Serializer.** A cookie session whose payload is deserialized with a native serializer is object
injection for whoever holds the signing key: Django `SESSION_SERIALIZER` (`PickleSerializer` removed in
Django 5.0 — a pre-5.0 tree with `signed_cookies` and pickle is the finding), Rails
`cookies_serializer` (`:marshal`/`:hybrid` in apps upgraded from before Rails 4.1; `:json` is the safe
value), Laravel `encrypt()`/`decrypt()` (`references/framework-checks.md`).

**Trust of session data.** Role or permissions copied into the session at login and never refreshed:
privilege revocation lags until expiry. State the lag.

## 3. Cookie policy: the setting names to read

| Stack | Where | Keys |
|---|---|---|
| Django | `settings.py` | `SESSION_COOKIE_SECURE`/`_HTTPONLY`/`_SAMESITE`/`_DOMAIN`, `CSRF_COOKIE_*`, `SESSION_ENGINE` |
| Laravel | `config/session.php`, `.env` | `driver`, `secure`, `http_only`, `same_site`, `domain`, `lifetime` |
| Rails | `config/initializers/session_store.rb`, `config/environments/production.rb` | `key`, `secure`, `same_site`, `config.force_ssl` |
| Symfony | `config/packages/framework.yaml` | `session.cookie_secure`, `cookie_samesite`, `cookie_httponly` |
| Spring | `application.*` | `server.servlet.session.cookie.secure`/`http-only`/`same-site`/`domain` |
| Express | `session({ cookie: {...} })` | `secure`, `httpOnly`, `sameSite`, `maxAge`, `proxy`; `app.set('trust proxy', ...)` |
| ASP.NET Core | `AddCookie`/`ConfigureApplicationCookie` | `Cookie.SecurePolicy`, `HttpOnly`, `SameSite`, `ExpireTimeSpan`, `SlidingExpiration` |

Three traps: a `Secure` cookie never being set behind a TLS-terminating proxy that the app does not
trust (`trust proxy`, `X-Forwarded-Proto`), which pushes developers to switch `secure` off; a `Domain`
attribute widening the cookie to every sibling subdomain; a `__Host-`/`__Secure-` prefix wanted but
absent. Absence of `SameSite` is not a control (browser defaults vary and carry carve-outs): read
the server-side CSRF defence.

A prefix that is present is enforced by the browser only. Read how the server's parser trims names
(Python's `str.strip()` on a decoded name removes Unicode whitespace too), treats `$Version`, quotes and
commas, and which duplicate wins: a sibling host may plant a cookie the parser reads as the prefixed one.
Run-side test: `skill_ref('web-session', 'cookies-fixation')`.

## 4. CSRF: procedure

**Step 1 — inventory** the cookie-authenticated state-changing entry points (section 1).

**Step 2 — find the framework default and every exemption.** Per stack, the default and the greps for
its switch-offs:

| Stack | Default | Exemption greps and decisions |
|---|---|---|
| Django | `CsrfViewMiddleware` in `MIDDLEWARE` | `@csrf_exempt`, `method_decorator(csrf_exempt, name='dispatch')`, `csrf_exempt(View.as_view())`; middleware absent; `CSRF_TRUSTED_ORIGINS` wildcards; DRF `SessionAuthentication` enforces CSRF only for session-authenticated requests, so an API that accepts session auth *and* is wrapped `csrf_exempt` without that class is open |
| Rails | `protect_from_forgery` (on by default for new apps via `config.load_defaults 5.2`, `default_protect_from_forgery`) | `skip_forgery_protection`, `skip_before_action :verify_authenticity_token`, `allow_forgery_protection = false` outside test, `protect_from_forgery with: :null_session` on a cookie-authenticated API, controllers inheriting `ActionController::API` |
| Laravel | `web` group's `ValidateCsrfToken` (`VerifyCsrfToken` before 11) | `validateCsrfTokens(except: [...])` in `bootstrap/app.php`, `$except` in the middleware class; a route under `routes/api.php` that authenticates with the session guard; Sanctum SPA mode must keep the `/sanctum/csrf-cookie` flow |
| Symfony | `framework.csrf_protection`; forms embed a token | form type `'csrf_protection' => false`; controller actions that never call `isCsrfTokenValid()`/`#[IsCsrfTokenValid]` for non-form POSTs; `framework.csrf_protection: false` |
| Spring Security | on by default for servlet apps | `csrf.disable()`, `csrf(AbstractHttpConfigurer::disable)`, `ignoringRequestMatchers(...)`, a `/api/**` carve-out where the API accepts the session cookie |
| ASP.NET Core | token antiforgery: `AddControllersWithViews`/Razor Pages enable it; **`AddControllers` does not** | `[IgnoreAntiforgeryToken]`, no `[AutoValidateAntiforgeryToken]` global filter, per-action `[ValidateAntiForgeryToken]` missing on POST, minimal-API form endpoints without `UseAntiforgery()`/with `DisableAntiforgery()`; a JSON endpoint on cookie auth is not covered. The automatic `Sec-Fetch-Site` middleware of .NET 11 does not reject endpoints that never read the form |
| Express/Koa/Fastify | **none** | no CSRF middleware at all; `csurf` is archived and unmaintained, so find the replacement (`csrf-csrf`, `csrf-sync`, `lusca`, `@fastify/csrf-protection`) or its absence; `cors({origin: true, credentials: true})` reflecting any origin; `express.json({type: '*/*'})` or JSON parsed from `express.text()` removes the content-type barrier |
| Next.js | Server Actions compare `Origin` to `Host`/`X-Forwarded-Host`; `POST`-only | Route Handlers (`route.ts`) are ordinary endpoints with no such check; `serverActions.allowedOrigins` entries; `origin: null` treated as a missing origin in 16.0.1-16.1.6 (CVE-2026-27978, GHSA-mq59-m269-xvcx); see `references/next-rsc-advisory-triage.md` |
| Go | none in `net/http` | `gorilla/csrf` or `http.CrossOriginProtection` (newer Go releases) absent or wrapped around only part of the mux |
| WordPress/plain PHP | `wp_verify_nonce`, `check_ajax_referer` | a nonce proves intent, not a capability: it is not a permission check (`skill_ref('code-audit-languages', 'lang-php')`) |

**Step 3 — token mechanics.** For each stack that has a token, read how it is validated:

- **Fail-open check.** `if (token && token !== expected) reject` accepts a request with no token at all.
  The negative control below catches it; the grep is `if .*token.* (&&|and) .*!=`.
- **Binding.** The token must be tied to the session (or signed with a key that is). A double-submit
  cookie that is not signed is forgeable by anything that can set a cookie on the domain (a sibling
  subdomain); one global static token is no token.
- **Transport.** A token accepted from the query string leaks through `Referer` and logs.
- **Method override.** `_method`, `X-HTTP-Method-Override`, `X-Method-Override` convert a safe-looking
  request into a state change after the method-based check ran; read the order.
- **Content type.** A JSON endpoint that parses its body regardless of `Content-Type` accepts a
  cross-site `text/plain` form.
- **Login, logout and OAuth.** Login CSRF (the victim is logged into the attacker's account), logout CSRF,
  and an OAuth callback with no `state` check (`references/crypto-oauth-saml-signed-values.md`, section 3).

**Step 4 — decide.** An exempt route is a finding only when a cookie authenticates it and the action is
worth forging. A webhook receiver or a bearer-only API legitimately exempt from CSRF has another
question — signature verification (`references/entrypoints-async-operational.md`).

## 5. Calibration, evidence and local proof

**Known-positive calibration.** Before trusting "no CSRF exemptions" from a sweep, seed a scratch
controller with one `@csrf_exempt` / `skip_forgery_protection` / `ignoringRequestMatchers` and confirm
the sweep lists it; a rule that cannot find the seeded exemption has told you nothing about the tree.

**Caller-side evidence.** Quote the exemption, the route it covers, the authentication that attaches to
it and the write sink it reaches (`path:line` each), and state the action's consequence (email change,
password change, transfer, role grant).

**Safe local proof** (when a local instance is used). Two seeded accounts, the application as shipped (production settings), no browser
required for the server half:

```bash
# victim session cookie from a legitimate login, then the forged request: no token, foreign Origin
curl -sS -b victim.jar -H 'Origin: http://127.0.0.1:8001' \
  -d 'email=attacker-controlled@example.test' http://localhost:8000/account/email -o /dev/null -w '%{http_code}\n'
```

- **Positive control:** the same request with the valid token succeeds (the probe works).
- **Negative control:** the request without the token is refused where the framework default is on; the
  *same* request refused on a sibling route and accepted on the exempt one isolates the exemption.
- **Browser half.** Whether a browser would send the cookie depends on its `SameSite` attribute and the
  *site*, and `localhost:8000` versus `localhost:8001` is **same-site** (the port is ignored), so a
  same-host test there proves nothing about `SameSite`. Use two host names (`localhost` for the application,
  `127.0.0.1`, or a name added to `/etc/hosts`, for the attacker page; no external DNS) and read the
  `Set-Cookie` attributes; drive a browser only if one is available in the session.

**Completion.** Every row of the section-1 table has a defence or a named exemption with proof; every
lifecycle stage of section 2 has a verdict; the `Set-Cookie` attributes of the production configuration
are quoted once. The impact line states the victim action and the precondition (a logged-in victim visits
an attacker page).

## Next steps

- Token and signature verification behind the session → `references/crypto-token-validation.md`
- Per-framework settings and secrets (`SECRET_KEY`, `APP_KEY`, machine key) → `references/framework-checks.md`, `references/framework-secrets.md`
- Ordering of gates and partial-auth sessions → `references/authz-mechanism-mapping.md`
- Exploitation → `web-session` (`skill_ref('web-session', 'cookies-fixation')`, `skill_ref('web-session', 'csrf-puzzling')`)
