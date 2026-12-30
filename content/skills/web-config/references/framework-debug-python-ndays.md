# Framework Debug Surfaces — Werkzeug, Django and Framework N-days

§5–§7 of the framework debug triage; the intro and the §1 probe table are in `skill_ref('web-config', 'framework-debug-php-java')`.

## 5. Werkzeug debugger and `/console`

Prerequisites: the app runs with the debugger on (`app.run(debug=True)`, `flask run --debug`, `FLASK_DEBUG=1`, `use_debugger=True`) or exposes the standalone `/console`. Any traceback page then offers an interactive prompt; the **console PIN** gates it unless `WERKZEUG_DEBUG_PIN=off`.

1. *Exposure (harmless)*: the `?__debugger__=yes&cmd=resource&f=style.css` probe of §1, or a traceback with the "interactive" frames and `var SECRET = "..."` in the page source. `Server: Werkzeug/x.y.z` gives the version.
2. *PIN status*: with the PIN on, the console shows a lock icon / PIN prompt. **Never guess the PIN**: after repeated wrong attempts the debugger refuses further authentication until the process restarts.
3. *PIN derivation* needs file-read access (`skill_ref('web-authz', 'path-traversal')`, LFI) to collect what the algorithm hashes: the running username, `modname` (`flask.app`), app class name, the absolute path of `flask/app.py` (or the app module), the MAC address as an integer (`/sys/class/net/<iface>/address`), and the machine identifier (`/etc/machine-id` or `/proc/sys/kernel/random/boot_id`, plus the cgroup name tail from `/proc/self/cgroup`). The exact inputs and hash (MD5 on older releases, SHA-1 on newer) are version-specific: compute with a local copy of the **same Werkzeug version**'s `werkzeug/debug/__init__.py` (`get_pin_and_cookie_name`) rather than a pasted script.
4. *Harmless execution proof, only when cleared (`state-change`)*: after authenticating with the derived PIN, evaluate `6*7` or `import sys; sys.version` in the console and screenshot the result. No shell commands, no file reads beyond the PIN inputs.
5. *Applicability of CVE-2024-34069*: Werkzeug **< 3.0.3** debugger can be driven from an attacker-controlled page if the victim developer visits it while the debugger runs on a trusted host (GHSA-2g68-c3qc-8985); this needs user interaction and is not an unauthenticated network RCE.

## 6. Django: `DEBUG=True`, `SECRET_KEY`, signed values

- **DEBUG exposure**: the debug 404/500 pages list URL patterns, installed apps, request metadata and a settings table. Django masks setting names matching `API|AUTH|TOKEN|KEY|SECRET|PASS|SIGNATURE|HTTP_COOKIE` (`SafeExceptionReporterFilter`), so the secret itself is usually not shown; custom setting names, DB URLs in plain keys, and `ALLOWED_HOSTS=['*']` are. Feed the URL inventory to `web-recon`/`web-authz`.
- **`SECRET_KEY` known** (settings file, `.env`, backup, source repo): it keys `django.core.signing` (signed cookies, `TimestampSigner`, password-reset tokens, `signed_cookies` sessions, `PasswordResetTokenGenerator`). Impact depends on configuration:
  - Session engine `django.contrib.sessions.backends.signed_cookies` with `SESSION_SERIALIZER = PickleSerializer` allows deserialization RCE; the default serializer has been JSON since Django 1.6 and `PickleSerializer` was removed in Django 5.0 (deprecated 4.1), so this is a **legacy-version** result. Check the settings and version before claiming it.
  - With JSON serialization, forging a session also needs the target user's `_auth_user_hash` (derived from the password hash), so a leaked key alone does not give arbitrary login; the same holds for password-reset tokens (they hash the password hash and last-login time).
- **Harmless proof**: a signature oracle, not an exploit. Generate two cookies/values with `django.core.signing` using your key, one correct and one with the signature changed, send each, and compare behaviour (invalid signature → `BadSignature` and a fresh session; valid signature with unusable payload → a different error or a deserialization failure). A differing response proves the key is accepted without altering any account.

## 7. Framework n-day triage (applicability before payloads)

For any fingerprinted framework or library version, answer these in order and record each answer:

1. **Exact version** from two independent sources (header + lockfile/asset path/error banner).
2. **Advisory**: the vendor advisory or GHSA/CVE record; copy the affected and fixed version ranges verbatim.
3. **Preconditions** from the advisory: feature enabled, deployment mode, hosting provider mitigations, auth state.
4. **Non-destructive applicability check** (version, a harmless behavioural probe, or a header-effect comparison); stop here unless exploitation is in scope.
5. **Backports**: distro/vendor builds fix without changing the version string; mark "version-vulnerable, fix unverified" rather than "vulnerable".

**Next.js middleware authorization bypass (CVE-2025-29927, GHSA-f82v-jwr5-mffw).**
- *Affected*: self-hosted Next.js using middleware, from 11.1.4 and before 12.3.5, 13.5.9, 14.2.25 and 15.2.3 (fixed in those releases). Mechanism: an external `x-middleware-subrequest` request header makes the framework treat a request as an internal middleware subrequest and skip middleware. The advisory lists Vercel- or Netlify-hosted apps, static exports, and apps that don't rely on middleware for authorization as not affected; check that wording for your target's host.
- *Probe*: find a path that middleware protects (redirects an anonymous request to a login, returns 401/403, or rewrites). With a tester account or none, send the same request twice, once with `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` (13.x and later; the value must name the middleware and repeat to reach the recursion limit; 12.x used `pages/_middleware`; with a `src/` layout the name is `src/middleware`) and once without. A protected response vs the real page, 2xx where the control gave 307/401/403, shows the bypass. Reading one page the account would not normally see is the proof; do not enumerate data behind it.
- *Negative controls*: the header against a path that middleware does not protect (no difference expected); a patched build (header ignored); a protected route that *also* checks authorization in the route handler (middleware skipped, handler still rejects: not a finding).
- *Chain*: middleware-only authorization, middleware-set CSP/headers and middleware rewrites are all skipped. `skill_ref('web-authz', 'access-control')` (framework-layer authorization) records the authorization consequence.

**React Server Components "React2Shell" (CVE-2025-55182; Next.js tracked it as CVE-2025-66478).**
- *Affected*: `react-server-dom-webpack`, `-parcel` and `-turbopack` 19.0.0, 19.1.0, 19.1.1, 19.2.0 (fixed 19.0.1, 19.1.2, 19.2.1); in Next.js, App Router applications on 15.x, 16.x and 14.3.0-canary.77 and later canaries until patched (15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7, 16.0.7). Pages Router, Edge runtime, and Next.js 13.x and 14.x stable are listed as not affected. Other frameworks bundling the packages (react-router RSC, waku, `@vitejs/plugin-rsc`, rwsdk, `@parcel/rsc`) are affected.
- *Applicability only*: identify the framework and exact versions from `package.json`/lockfile/`_next` asset hashes; the issue is pre-authentication unsafe deserialization in the Flight request path, so on a target the stop point is **version-vulnerable, patch unverified** unless the operator authorizes a lab reproduction against a local build. Do not send Flight exploit payloads to production.

Done when each framework on the target has the five answers above, each debug surface in §1 has a recorded status, and no destructive endpoint was called.
