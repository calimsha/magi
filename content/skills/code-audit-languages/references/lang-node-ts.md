
# Code Audit — Node.js / TypeScript

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: the surface splits between server code and code that ships to the browser, with different sink
sets. Decide which you are looking at before reading.

## Entry points

| Framework | Declaration to grep | Modelled by stock CodeQL |
|---|---|---|
| Express | `app.get/post/use`, `router.*` | yes |
| Koa / Hapi / Fastify | `router.get`, `server.route`, `fastify.get` | mostly |
| NestJS | `@Controller`, `@Get`/`@Post`, `@Body`/`@Param`/`@Query` | partly |
| Next.js | `pages/api/*`, App Router `route.ts`, server actions (`"use server"`) | partly |
| Remix / SvelteKit / Nuxt | `loader`/`action`, `+page.server.ts`, `server/api/*` | partly |
| GraphQL | resolver maps, `@Resolver`/`@Query` | partly |
| Socket.io / ws | `socket.on(...)`, `ws.on('message')` | **often not** |
| Electron | IPC `ipcMain.handle`, preload bridge | separate threat model |
| Serverless | `exports.handler`, `functions/*` | partly |

Sources: `req.query/body/params/headers/cookies/files`, WebSocket messages, message-queue
payloads, `process.argv`, `process.env` where an attacker influences it, and — for
anything with a browser half — `location`, `document.referrer`, `postMessage` data,
`window.name`, and `localStorage`.

**"use server" functions in Next.js are HTTP endpoints.** They look like local function
calls and are invoked by anyone who can post to the action id, with no route file to
grep. Enumerate them explicitly.

Next.js has version-gated advisories (middleware bypass, RSC protocol RCE and its
follow-ups, Server Action CSRF/SSRF, image pipeline) whose preconditions the tree answers: router,
middleware or proxy, `"use server"` files, features, host. A `middleware.ts`/`proxy.ts` authorization check
is not the data boundary: Server Functions and route handlers authorize for themselves.
→ `skill_ref('code-audit-methodology', 'next-rsc-advisory-triage')`

The GraphQL and Socket.io/ws rows hide N operations behind one route: every field resolver
and every `socket.on` action is its own entry point, and the guard ran once for all of
them (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`). Serverless, queue and scheduled handlers have no
request context at all (`skill_ref('code-audit-methodology', 'entrypoints-async-operational')`).

## Sink catalogue — server

**Code execution** — `eval`, `new Function`, `vm.runInThisContext` /
`vm.runInNewContext` (the `vm` module is **not a security sandbox** — say so if
it is being used as one), `require()` with a dynamic path, `child_process.exec`/`execSync`
(shell) versus `execFile`/`spawn` (argv, safer but still argument-injectable; a Windows batch
target is the spine's exception).
→ `web-injection-other`

**Prototype pollution** — the one to check first on any Node tree. Recursive merge
utilities (`_.merge`, `_.defaultsDeep`, `Object.assign` in a loop, hand-rolled `deepMerge`),
`JSON.parse` output fed into a merge, query-string parsers that build nested objects
(`qs` with depth), `Object.setPrototypeOf`, bracket assignment `obj[a][b] = c` with
attacker-controlled keys. Polluting `__proto__` or `constructor.prototype` turns into
authorization bypass, DoS, or RCE through a downstream gadget.
→ `web-injection-prototype-pollution`

**NoSQL injection** — a Mongo query built from `req.body` where a value may be an
*object*: `{username: req.body.user}` becomes `{username: {$ne: null}}` if the body sends
an object. The audit question is whether inputs are type-checked before reaching the
query, not whether they are escaped.
→ `web-injection-sqli` (NoSQL section)

**SQL** — template literals in `knex.raw`, `sequelize.query`, `pool.query` with `${}`
interpolation; TypeORM `query()`; Prisma `$queryRawUnsafe`.
→ `web-injection-sqli`

**Deserialization** — `node-serialize`'s `unserialize` (IIFE payload → RCE),
`serialize-javascript` misuse, `js-yaml` `load` on old versions, `funcster`.
→ `web-injection-deserialization`

**Path traversal** — `fs.*` and `res.sendFile` with `path.join(base, userInput)`; note
`path.join` does *not* confine to `base` — `path.resolve` + `startsWith(base + path.sep)` on the
resolved base does (without the separator, `/srv/data-old` passes). `express.static` with a user-derived root; archive extraction (zip
slip) in `tar`/`unzipper`/`adm-zip`.
→ `web-authz`

**SSRF** — `fetch`, `axios`, `got`, `request`, `http.get` with a caller-supplied URL;
image/PDF/screenshot services; webhook registration; `puppeteer.goto`.
→ `web-injection-ssrf`

**SSTI** — `pug.render`, `ejs.render`, `handlebars.compile`, `nunjucks.renderString` on
a user-supplied *template*. EJS also has the compiled-template option-injection class
(`outputFunctionName`) where options come from the request.
→ `web-injection-ssti`

**Regex DoS** — nested quantifiers on user input; ubiquitous in hand-rolled validators.
→ `web-injection-other`

**Authorization** — an authentication middleware named on the route or mounted on the
router (`passport.authenticate`, `requireAuth`, `isAuthenticated`, `verifyToken` and their
kin), and the routes registered before it or on another router; NestJS `@UseGuards` and
`@Roles` per controller and per handler; `jwt.verify` and `getServerSession`/`getSession`
in a handler body, and the `res.status(401)`/`403` that follows. `gate_census` counts these
per entry-point file (`skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`).
→ `web-authz`

Token verification (`jwt.verify` versus `jwt.decode`, algorithm pinning, `aud`/`iss`) is its own review:
`skill_ref('code-audit-methodology', 'crypto-token-validation')`; middleware order, NestJS guards and the ORM `undefined`-filter trap:
`skill_ref('code-audit-methodology', 'framework-checks-rails-aspnet-node')`.

## Sink catalogue — client and SSR

`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`,
`setTimeout`/`setInterval` with a string, `location`/`location.href` assignment,
`element.setAttribute('href'|'src', ...)` with `javascript:`, jQuery `$(userInput)` and
`.html()`, React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrust*`,
Svelte `{@html}`. Server-side rendering of unescaped state into a `<script>` block is the
same bug with a server-side sink.
→ `web-client-side`, `web-xss`

**A sanitised string is not the live DOM.** DOMPurify's verdict covers one parse of one tree.
`rg -n 'SAFE_FOR_TEMPLATES|IN_PLACE|CUSTOM_ELEMENT_HANDLING|PARSER_MEDIA_TYPE|addHook|setConfig'`,
and follow each output: a second parse by `innerHTML` can join braces that a template engine then
compiles; under `IN_PLACE` a hook that removes a parent or sibling leaves that subtree unsanitised.
Tests in `skill_ref('web-xss', 'sanitizers-mxss')`.

## Node/JS footguns

**`==` and implicit coercion.** `[] == false` is true; `"1" == 1` is true. Strict
equality in security comparisons, and `crypto.timingSafeEqual` for secrets.

**`parseInt`/`Number` on untrusted input.** `parseInt("12abc")` is 12; `Number("")` is 0.
A length or quota check built on either is bypassable.

**TypeScript types are erased at runtime.** A parameter typed `string` can be an object
at runtime if it came off the wire without validation. **Never treat a TypeScript type
annotation as a validation control** — the only real check is a runtime validator (zod,
joi, class-validator) actually invoked on that path.

**`process.env` in client bundles.** Next.js `NEXT_PUBLIC_*` and equivalents ship to the
browser; a secret assigned to one is public. Grep the built bundle, not just the source.

**Dependency install hooks.** `preinstall`/`postinstall` in `package.json` run arbitrary
code at install time — an audit item for the tree's own manifest and a pivot for
`cicd-methodology` `skill_ref('cicd-methodology', 'scm-self-hosted-protection')`.

**Source maps in production.** `.js.map` published alongside a bundle hands the reader
the original TypeScript. Report as a finding on the target and use as recon —
see `skill_ref('web-api', 'recon')`.

## Analysers

If CodeQL is missing, hand back the prerequisite, continue Semgrep/manual review and record the coverage gap.

- **`codeql`** (operator-provisioned: check `command -v codeql`) — buildless JavaScript/TypeScript extractor.
  Stock query suite: `codeql/javascript-queries:codeql-suites/javascript-security-extended.qls`. Good on
  prototype pollution and DOM XSS.
- **`semgrep`** (installed) — fast, good rule coverage for Node, and the right tool for
  "is this validator actually called on this path" questions.
- `npm audit` / `yarn audit` (installed) — dependency CVEs; noisy on transitive dev
  dependencies, so filter to production.
- Optional: `njsscan`, `retire.js` for known-vulnerable front-end libraries.

## Next steps

- Framework not modelled (Socket.io handlers, an in-house router) → `skill_ref('code-audit-methodology', 'framework-modeling')`
- Triaging a large `javascript-security-extended` run → `skill_ref('code-audit-methodology', 'taint-triage')`
- Proving a prototype-pollution gadget actually reaches → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- The entry point is a GraphQL resolver or a `socket.on` action → `skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`; a serverless or queue handler → `skill_ref('code-audit-methodology', 'entrypoints-async-operational')`
- JWT/OAuth/SAML verification, signed cookies, randomness, `rejectUnauthorized: false` → `skill_ref('code-audit-methodology', 'crypto-token-validation')`
- `express-session`/`cookie-session`, CSRF middleware (`csurf` is archived), Server Action Origin checks → `skill_ref('code-audit-methodology', 'session-csrf-review')`
- Express/Nest/Fastify configuration checks; a Next.js tree → `skill_ref('code-audit-methodology', 'framework-checks-rails-aspnet-node')`, `skill_ref('code-audit-methodology', 'next-rsc-advisory-triage')`
- multer/busboy/formidable → `skill_ref('code-audit-methodology', 'upload-pipelines')`; stack traces and `NODE_ENV` → `skill_ref('code-audit-methodology', 'error-handling-logging')`; body limits, ReDoS, async races → `skill_ref('code-audit-methodology', 'resource-exhaustion')`, `skill_ref('code-audit-methodology', 'concurrency-races')`
- A framework secret (`AUTH_SECRET`, `cookie-session` keys, a JWT HS secret) found in the tree → `skill_ref('code-audit-methodology', 'framework-secrets')`
- Exploitation: `web-injection-prototype-pollution`, `web-client-side`, `web-injection-ssti`
