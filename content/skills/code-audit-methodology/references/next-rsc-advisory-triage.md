
# Code Audit Next.js & React Server Components — Advisory Triage from the Tree

Scope/ROE and severity caveats: see `code-audit-methodology`.

Turns a `package-lock.json` plus a directory listing into a per-advisory verdict: most Next.js and React
Server Components (RSC) advisories are **preconditioned** on the router in use, a feature flag, the host OS or
where authorization lives. Advisory *data* (current ranges, new CVEs) is the handler's `cve` helper's work
(`skill="cve-research"`, with the exact versions from step 1; other roles hand it back); the table below is a
dated snapshot. Where a dynamic check is taken is the spine's boundary.

## Scope

- Step 1: the facts to extract from the tree (versions, router, features, deployment)
- Step 2: advisory families, their preconditions and what source evidence settles each
- Step 3: reachability decisions, including "authorization lives in middleware"
- Step 4: safe local proof per family, with controls → `references/next-rsc-local-proof.md`
- Step 5: fixed-version traps, incomplete fixes, secrets, the matrix, completion

## Step 1 — Extract the facts (read-only)

```bash
cd /workspace/<name>
# resolved versions, npm lockfile v2/v3
jq -r '.packages | to_entries[] | select(.key|test("node_modules/(next|react|react-dom|react-server-dom-[a-z]+|sharp|@next/swc-[a-z0-9-]+)$")) | "\(.key) \(.value.version)"' package-lock.json
rg -n -A1 '^"?next@' yarn.lock;  rg -n '^\s+/?next@[0-9]' pnpm-lock.yaml        # yarn / pnpm
# router, middleware/proxy, server functions, client boundary
ls -d app src/app pages src/pages 2>/dev/null
ls middleware.* proxy.* src/middleware.* src/proxy.* 2>/dev/null
rg -n "matcher" middleware.* proxy.* src/middleware.* src/proxy.* 2>/dev/null
rg -ln "^['\"]use server['\"]" -g '*.{ts,tsx,js,jsx}' -g '!node_modules'
rg -n "output|i18n|remotePatterns|serverActions|allowedOrigins|ppr|cacheComponents|useCache|turbopack|experimental" next.config.* 2>/dev/null
rg -n "next/og|ImageResponse|next/image|\"use cache\"|'use cache'" -g '*.{ts,tsx,js,jsx}' -g '!node_modules' | head -40
```

Record, as `record_map(components=[{"component": "<app path>", "facts": [...]}])`: `next=<version>`, `react=<version>`,
`router=app|pages|both`, `server-functions=<count of use-server files>`, `auth-location=middleware|proxy|page|dal`,
`features=<ppr, use-cache, i18n, next/og, image remotePatterns>`, `host=<vercel|netlify|self-hosted|windows|docker base>`.

Facts that decide reachability and that the lockfile hides:

- **`next` is the version of record for Next apps.** The Next advisories are versioned by `next` release and
  Next vendors its own compiled copy of the React runtime (the listing below shows it); the standalone `react-server-dom-webpack|parcel|turbopack` packages
  matter for the *other* RSC consumers — React Router's RSC APIs, Waku, `@parcel/rsc`, `@vitejs/plugin-rsc`,
  `rwsdk`.
  Check both: `ls node_modules/next/dist/compiled | rg react-server-dom` shows what the installed `next`
  carries.
- **Canary tags** (`14.3.0-canary.77` onward, `15.x-canary`) are version ranges of their own in these advisories.
- **Pages Router versus App Router** decides most RSC rows: RSC protocol advisories need the App Router.
- **Hosting.** The vendor statements are per advisory: for CVE-2025-29927 Vercel-hosted deployments were
  protected and Netlify and Cloudflare Workers were never affected, while static exports were never affected
  (no middleware runtime);
  for the RSC family hosting-provider mitigations were temporary: do not rely on them.

## Step 2 — The advisory families (snapshot as of 2026-12-03)

Ranges are from the GitHub Advisory Database entries for npm `next`; anything newer is the `cve` helper's to
re-read. "Precondition" is what the **source** must show.

| Family | Advisory | Affected `next` | Precondition in the tree |
|---|---|---|---|
| Middleware auth bypass, internal header | CVE-2025-29927, GHSA-f82v-jwr5-mffw | 12.x < 12.3.5, 13.x < 13.5.9, 14.x < 14.2.25, 15.x < 15.2.3 (11.x: workaround only) | a self-hosted `next start`/standalone server whose authorization or rewrites live in middleware |
| Middleware/proxy bypass, URL variants | CVE-2026-44573 GHSA-36qx-fr4f-26g5 (Pages + i18n, `/_next/data/<buildId>/<page>.json`); CVE-2026-44574 GHSA-492v-c6pp-mqqv (dynamic route parameter injection); CVE-2026-44575 GHSA-267c-6grr-h53f and CVE-2026-45109 GHSA-26hh-7cqf-hhc6 (App Router `.rsc`/segment-prefetch variants); CVE-2026-64642 GHSA-6gpp-xcg3-4w24 (Turbopack + a single i18n locale) | ranges start at 12.2.0 / 15.2.0 / 15.4.0 / 16.0.0 by advisory; first patched only on 15.5.x (15.5.16, 15.5.18) and 16.x (16.2.5, 16.2.6, 16.2.11) | the same: authorization decided in middleware/proxy matchers; the i18n, Turbopack or App Router condition named in each |
| RSC protocol RCE | CVE-2025-55182 (React) / CVE-2025-66478, GHSA-9qr9-h5gf-34mp | 15.x, 16.x, 14.3.0-canary.77+; **not** 13.x, 14.x stable, Pages Router, Edge Runtime | App Router with RSC; no `"use server"` file is needed (React: an app that supports RSC may be vulnerable without server function endpoints) |
| RSC follow-ups | DoS CVE-2025-55184, CVE-2025-67779, CVE-2026-23864 (GHSA-mwv6-3258-q52c, GHSA-5j59-xgg2-r9c4, GHSA-h25m-26qc-wcjf); source exposure CVE-2025-55183 GHSA-w37m-7fhw-fmv9 | same App Router population (source exposure: 15.x/16.x) | a Server Function that stringifies an argument for exposure; **secrets hardcoded in source**, not `process.env` |
| Server Functions, later | CVE-2026-64643 GHSA-955p-x3mx-jcvp (action IDs disclosed through client chunks: a recon primitive); GHSA-673q-mjm6-r5xr (RCE, `use cache` functions returning typed arrays; 16.0.0-16.4.0, fixed 16.4.1); CVE-2026-64641 (DoS, GHSA-m99w-x7hq-7vfj) | App Router; `use cache` requires Cache Components | `"use server"` files; `"use cache"` functions and what they return |
| Server Action CSRF / SSRF | CVE-2026-27978 GHSA-mq59-m269-xvcx (`origin: null` bypasses the Origin check, 16.0.1-16.1.6); CVE-2024-34351 GHSA-fr5h-rqp8-mj6g (SSRF in Server Actions, 13.4.0-14.1.0); CVE-2026-64649 GHSA-89xv-2m56-2m9x (SSRF on custom servers) | by advisory | Server Actions that redirect; a **custom server** (`next({...})`); no CSRF token on sensitive actions |
| Image pipeline and native libraries | GHSA-2xp9-vwfh-vxw4 (AVIF, `libheif` via `sharp`); GHSA-2464-fhr4-w9xw (SVG, glibc Linux, `sharp` >= 0.35.5); GHSA-vcvr-r3jv-pc5j (`next/og` `ImageResponse`, Node implementation, attacker-controlled SVG content; Edge implementation unaffected); CVE-2026-75604 GHSA-p293-qw3h-jr36 (RCE, Windows-hosted servers) | by advisory | `next/image` with a loader that accepts attacker URLs or files, `next/og` fed request values, the host OS, the container's libc, the resolved `sharp` |
| Cache confusion and poisoning | e.g. CVE-2024-46982, CVE-2025-49826, CVE-2026-44576, and the `use cache` cross-user advisories of 2026 | by advisory | self-hosted behind a CDN with ISR/SSG, shared fallback shells, `use cache` keyed on arguments that omit the principal (`references/concurrency-races.md`, section 2.5) |

Two observations that change a matrix row without opening any code:

- The advisories published after January 2026 list first-patched versions **only on 15.5.x and 16.x**. A tree
  on 14.x or on 15.0-15.4 has *no fixed version in its own line* for those rows: the verdict is "affected,
  upgrade the line", not "patch available".
- The fixed versions printed in the first RSC advisory (15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7, 16.0.7)
  were superseded; see step 5.

## Step 3 — Reachability decisions

**Middleware or proxy as the only authorization.** For every middleware bypass row, answer:

1. What does the middleware/proxy decide — authentication redirect, role check, rewrite, header injection (CSP, cookies)?
   (`rg -n "NextResponse\.(redirect|rewrite|next)" middleware.* proxy.*`.)
2. Is the decision **repeated at the data boundary** — every page/route handler/Server Function calling the
   same server-only check, reading the session itself, returning only the caller's records? Authorize
   inside each Server Function and route, never by a Proxy matcher alone: a matcher that excludes a path also
   skips the Server Function calls on it.
3. Verdict: *authorization bypass* (the data boundary trusts the middleware), *non-authorization effect* (the
   bypass skips a CSP header, a locale rewrite or a cache-shaping rewrite), or
   *not affected* (no middleware, or Pages-only for an App Router row).

**RSC protocol rows.** App Router present and `next` inside the range is the whole precondition for the RCE:
exposure does not depend on how many Server Functions you wrote. The verdict is a version fact plus the
router fact; the audit's work is evidence quality (which lockfile, which workspace, which deployed build) and
the blast radius (what the server process can reach, which secrets are in its environment).

**Source-exposure row.** List every `"use server"` function and look for **hardcoded secrets inside the
function body or in modules it inlines**; `process.env.X` is not exposed by this advisory.
A hardcoded secret in the tree is also its own finding (`references/secrets-history.md`).

**Server Functions in general.** They are HTTP endpoints reachable by direct POST whether or not UI imports them;
the encrypted, rotating action IDs are not an authorization control (CVE-2026-64643 leaks the IDs
through client chunks). Each function must authenticate and authorize its own caller, validate its
arguments, and check ownership of the object (`references/authz-mechanism-mapping.md`).

**Image and native rows.** Reach by feature: is `next/image` or `next/og` used, with what remote patterns, which
`sharp` resolved, which libc in the image (`FROM` line of the Dockerfile), which OS in the deployment notes.

## Step 4 — Safe local proof, per family

Send the request pair per family where the spine puts the proof; for a local build, at the locked version and
run as shipped: `references/next-rsc-local-proof.md`. A verdict from steps 1-3 stays a reading until that
proof (or a stated reason it cannot run) is attached.

## Step 5 — Traps, secrets, the matrix, completion

- **Never close a row at "the first fixed version".** The React2Shell fix (React 19.0.1 / 19.1.2 / 19.2.1) was
  followed by DoS and source-exposure advisories, and the first DoS fix was itself incomplete (CVE-2025-55184,
  then CVE-2025-67779, then CVE-2026-23864); the earlier patched versions are vulnerable to the later issues
  and 19.0.4 / 19.1.5 / 19.2.4 are the safe floors. The middleware family repeated with URL variants. Record the advisory *chain*, take the highest
  first-patched version across all advisories for the line, and ask the `cve` helper for anything newer.
- **Vendor remediation tools modify the tree** (`npx fix-react2shell-next` bumps versions). The audit is
  read-only: record the recommended versions instead of running it.
- **Secrets.** The vendor advises rotating application secrets when an application was online and unpatched
  inside the RSC exposure window (their notice names 4 December 2025, 13:00 PT). State it in the report as
  the vendor's guidance for the operator; do not rotate or test anything yourself.
- **Matrix row per advisory:** advisory id, the `next`/React versions affected, precondition, source evidence
  (`path:line` of the router directory, the middleware file, the `"use server"` files), verdict (affected /
  not affected / hardening), proof pointer, and the handoff to the `cve` helper for currency.
- **Completion:** every family in step 2 has a verdict for the tree with its precondition evidence, the middleware
  decision of step 3 is stated (bypass, non-authorization effect, or none), and no row is closed on a fixed version
  without the chain check.

## Next steps

- Per-framework authorization, sessions and CSRF beyond Next → `references/framework-checks.md`, `references/session-csrf-review.md`
- Server Action CSRF and cache-key leakage → `references/session-csrf-review.md`, `references/concurrency-races.md`
- Version matrix and incomplete-fix hunting from the diff → `references/patch-diff-version-matrix.md`
- Node sink catalogue → `skill_ref('code-audit-languages', 'lang-node-ts')`; advisory currency → the handler's `cve` helper (`skill="cve-research"`)
