# FastAPI and NestJS — Black-Box Gaps

Source-side checks live in `skill_ref('code-audit-languages', 'lang-python')` (FastAPI) and
`skill_ref('code-audit-methodology', 'framework-checks-rails-aspnet-node')` (NestJS). Linked library versions are
component facts for `cve-research`. Check Starlette/Fastify/Express/V5 advisories against the deployed build first; a
parser issue applies only if that build contains it.
Fingerprinted versions are checked through the `cve` helper (`skill_ref('web-config', 'framework-debug-python-ndays')`
§7); a banner only hints; it does not prove a finding.

## FastAPI / Starlette

**Fingerprint.** `server: uvicorn` (often without a version) names the ASGI front; `/openapi.json`, `/docs` and
`/redoc` reachable confirm the docs surface; a `WWW-Authenticate: Bearer` challenge from a 401/403 shows an
`OAuth2PasswordBearer`/`HTTPBearer` dependency; a validation error shaped
`{"detail":[{"loc":[...],"msg":"...","type":"..."}]}` with a default 422 is Pydantic via FastAPI.

**Recon from the schema.** `/openapi.json`, `/docs` and `/redoc` (also `/api/openapi.json`, `/internal/openapi.json`)
give every route, parameter, `securitySchemes`, scope and `servers[]` URL. The full spec attack surface — alternate
bases, per-operation `security`, drift and spec-absent routes — is `references/recon.md`. Framework-specific detail:
`include_in_schema=False` hides a route from the schema and nothing else, while it stays in `app.routes`; a mounted
Starlette sub-app (`/admin`, `/static`, `/metrics`) does not inherit the parent's middleware stack, so request each
mount directly and compare its auth and CORS decision with the top-level route.

**Dependency and auth gaps.** FastAPI uses `Depends` for both input parsing and security. `Depends(oauth2_scheme)`
returns the token string only — a route that treats its presence as authentication, or checks scopes outside
`Security()`, accepts unsigned/forged tokens. Test: missing token vs
malformed token vs valid token of another role; strip `Authorization` on every documented and hidden operation and
compare 200 against the expected 401/403; a token with a scope the operation should not need, and one without its
supposed scope; a syntactically valid unsigned/self-signed/`alg: none` token where the code path only decodes;
expired tokens and tokens for another client/audience/issuer; `kid`/`jku` abuse if a custom key lookup is present
(`skill_ref('web-session', 'tokens-hsts')`); issuer/audience cross-service reuse. Enumerate which routes answer
without the auth dependency their siblings require, including the same operation through another router/base path
(`/v1/` vs `/internal/`), where one router may lack the dependency the other has.

**IDOR and tenant binding.** With user A's token on user A's object and user B's object: a different object ID in
path, query or body is the first probe. Repeat with tenant selectors (`x-tenant-id`, `x-organization`, `X-Tenant`)
kept at user A's tenant versus another tenant; a server-side tenant header injected by a proxy is a configuration
question for the white-box read. A job/export endpoint that accepts an ID and returns later is tested by creating the
job as A for an ID A cannot read; the task must re-check at execution. Keep created jobs as fixtures.

**Pydantic coercion and extra fields.** `extra = "allow"` on a model lets a client inject fields the UI never sends
(`role`, `ownerId`, `tenantId`, `isAdmin`, `permissions`); send them alongside valid required fields and read whether
the response echoes the escalated value. Type coercion accepts `"1"` for int, `"true"` for bool, empty string for
`None`, and numeric strings in unions; `Extra`/`Annotated` union and discriminated-union branches can route a value
down an unintended validator. Test alternate JSON types, `null`, arrays sent in place of scalars, unions/`Annotated`
with both branch shapes, nested objects without the expected structure, array elements with foreign IDs or extra
fields, and duplicate keys in raw JSON (serializer collapse).

**Content-Type switching.** The same path parsed as `application/json`, `application/x-www-form-urlencoded` and
`multipart/form-data` can pass through different validators or hit a branch that skips the Pydantic model. Resend the
accepted body under each content type and compare validation responses; a request rejected as JSON that succeeds as
form or multipart is a differential. Also test duplicate query keys, header/cookie case variants, a JSON charset
variant, and `X-HTTP-Method-Override`/`_method` reaching a write path through anything the front proxy treats as read.
For Starlette `request.form()`, test URL-encoded and multipart size limits separately; a limit on one parser may not
cover the other, and a large file crossing memory-to-disk spooling can block the event loop (do not test that without
explicit DoS authorization; note the version instead).

**Trusted proxy, host and CORS.** `ProxyHeadersMiddleware` trusts `X-Forwarded-For`/`X-Forwarded-Proto` from any peer
unless it has an explicit trusted-proxy network list: spoofing those headers (or `X-Real-IP`) can satisfy an IP
allowlist or change generated links. With no `TrustedHostMiddleware`, `Host` poisoning affects absolute URLs,
password-reset links and redirects (`skill_ref('web-injection-http', 'host-header')`). Malformed Host values can alter
`request.url` reconstruction used in middleware authorization while routing stays the same; compare middleware-gated
vs direct handler behavior with a malformed Host. Send `Host: attacker.tld` and read any emitted absolute URL,
redirect or reset link. For CORS, send `Origin: https://attacker.tld` against `/api/me` with credentials; check
reflection, `Access-Control-Allow-Credentials: true`, wildcard `allow_origin_regex`, and compare preflight `OPTIONS`
with the actual request.

**Background tasks.** `BackgroundTasks` that act on an object id from the request
often re-read ownership only at request time, not at execution; the job may succeed on a foreign id you passed after
the request returned. Job result endpoints (`/jobs/{id}`, `/tasks/{id}/result`) are IDOR candidates.

**Other channels and shared sinks.** WebSocket handshake/per-message auth and frames: `references/websocket.md`;
SSE/streaming responses have their own connection auth. Jinja2 `Jinja2Templates` autoescape and custom filters/globals
(template preview or bio fields): test `{{7*7}}` only as an arithmetic marker where user input renders server-side;
full SSTI payloads are in `skill_ref('web-injection-ssti', 'detection-oracle')`. User-supplied URLs in imports,
previews, webhooks and `httpx`/`requests` calls follow `skill_ref('web-injection-ssrf', 'detection-vectors')`
(redirect following is on by default in both libraries — test a 302 to an internal target).
`UploadFile.filename` path separators, control characters, NUL-like encodings, served content type and storage path
verification: `skill_ref('web-business-logic', 'file-upload')`.

## NestJS

**Fingerprint.** The default exception envelope `{"statusCode":401,"message":"Unauthorized","error":"Unauthorized"}`
names NestJS; a class-validator `message` array (`"email must be an email"`) is `ValidationPipe`; `x-powered-by:
Express` or Fastify adapter hints identify the HTTP adapter; `/api`, `/api-json`, `/api-docs`, `/swagger` and `/docs`
point to `@nestjs/swagger`; `/graphql` with Apollo Sandbox is `@nestjs/graphql`; `/socket.io/` is a Socket.IO gateway.

**Guard mapping by observation.** Guards run global → controller → method; a handler missing the guard its siblings
have is the common gap. `@Public()`/`@SkipThrottle()` metadata can skip a global auth guard when applied too broadly;
`@UseGuards` on the controller class does not cover a handler added later in another module without it. Fetch the
Swagger document and list every path/method with its declared security: an operation the document marks
bearer-protected that answers 200/403 anonymously instead of 401 is a guard gap; one with no security entry that the
UI gates by role is a validation target. Probe verbs not in the document, older version prefixes still live without
the newer guard, and hidden routes (`/internal/`, `/admin/`, `/health/`):

```bash
curl -s "https://<target>/api-json" | jq -r '.paths | to_entries[] | "\(.key)\t\(.value | keys | join(","))"'
for p in $(curl -s "https://<target>/api-json" | jq -r '.paths | keys[]'); do
  printf '%s ' "$p"; curl -s -o /dev/null -w '%{http_code}\n' "https://<target>${p}"
done
```

Probe each route in a controller as the lowest role and unauthenticated; look for 200 vs 401/403 differences, and
try method/version siblings (`/v1/...` vs `/v2/...`, trailing slash, HEAD/OPTIONS). `NODE_ENV=production` still leaves
the Swagger path list reachable if the setup is not gated by environment — read the `SwaggerModule.setup` call.

**ExecutionContext switching.** A guard reading only the HTTP request (`switchToHttp().getRequest()`) may return `true`
for WebSocket or RPC contexts. If the same business logic is exposed over WebSocket or a message transport, invoke it
through that transport with the same payload and no HTTP token. `Reflector` key mismatch (`SetMetadata('roles', …)` vs
guard reading `'role'`) defaults to allow when metadata is absent; test the routes decorated with role guards as an
unprivileged token. `applyDecorators()` compositions can accidentally override a stricter guard with a permissive one —
compare decorated and undecorated siblings.

**Module boundary symptom.** An internal/admin operation that Swagger lists under `/internal/` or `/admin/` with no
auth scheme and that answers anonymously is a global-module provider or controller reachable
outside its intended context; verify the response contains internal data or performs a privileged action before
calling it a finding.

**ValidationPipe gaps.** `whitelist: true` without `forbidNonWhitelisted: true` strips extras silently; earlier
middleware/interceptors may already have seen them, so check a downstream effect (email side effect, log, second
sink). `@ValidateNested()` without `@Type(() => Child)` leaves nested payloads unvalidated; `@IsArray()` without
`@ValidateNested({ each: true })` and `@Type` accepts arbitrary object elements; `@ValidateIf()` and validation groups
skip whole paths; a missing `ParseIntPipe`/`ParseUUIDPipe` on `@Param('id')` lets raw strings reach an ORM (test with
a safe filter and watch for 500/leak). `transform: true` coerces strings (`"true"`, `"1"`, `"null"`) and downstream
truthiness checks can trust the wrong type. Send extra fields (`role`, `is_admin`, `tenantId`) to a creation/update
endpoint; test nested objects inside arrays, `null` where an object is expected, and non-UUID strings in path params.
CRUD-generator parameters are a separate surface: `?filter=is_admin||$eq||true`, `?join=user||email,role`,
`?sort`/`?select`/bulk operations (`createMany`/`updateMany`).

**Serialization and cache interceptors.** Without a global `ClassSerializerInterceptor`, `@Exclude()` fields (password
hashes, MFA secrets, refresh-token hashes, internal ids) are returned. `@Expose({ groups })` admin-only fields leak
when groups are not enforced per request. Eager TypeORM/Prisma relations expose whole object graphs. `CacheInterceptor`
keyed without identity returns one user's cached response to another: authenticate, fetch a route, then fetch the
same route unauthenticated/with a second account and compare; a cache hit with another identity's marker is the
proof. Compare `ETag`/`Vary` across principals too. Raw entity leaks from Passport `validate()` returning the full DB
row into `req.user` appear in responses and error objects.

**WebSocket gateways.** HTTP guards do not apply to `@WebSocketGateway`; `@UseGuards` must be explicit. Auth deferred
from `handleConnection` to a message handler leaves unauthenticated message sends possible; `@SubscribeMessage`
handlers that count on connection-level auth never performing per-message checks; room/namespace joins are IDOR shapes. Connect
anonymously, probe another user's room, then replay a captured authenticated frame on a second connection. Use the
WebSocket matrix in `references/websocket.md`.

**Microservice transports.** `@MessagePattern`/`@EventPattern` handlers often lack HTTP guards because they are
"internal". If the broker (Redis, NATS, Kafka, RabbitMQ, MQTT) is reachable from the network or an exposed admin UI, a
message can be published bypassing HTTP security and the HTTP-only `ValidationPipe`. Record the reachability first
(port scan results, credentials) before publishing anything; an unauthenticated broker is itself the finding, and
injecting a message into a live handler is a state change — scope the proof to an operator-approved fixture or report
reachability only.

**Adapter, schema and parser boundaries.** Resolve Nest/Express version and the effective query parser: only when
`qs`/nested parsing is on do `?filter[a]=b` operator semantics apply; Express 5 and Fastify 5 schema enforcement
differ — a route declared with a Fastify schema may not enforce it unless the schema is attached and the validator is
active. Pre-guard parsing: `X-HTTP-Method-Override`/`_method` and `application/x-www-form-urlencoded` can reach
handlers whose guards assume JSON; path-param duplication (`/users/123?id=456`) leaves guard and handler reading
different values. Probe nested query objects (`filter[$ne]=x`), duplicate keys, and values that fail the declared
schema; a 200 with invalid shape shows the schema is metadata only.

**Throttling, JWT and ORM.** `@SkipThrottle()` on auth/OTP routes; an in-memory throttler (per instance, resets on
restart, not shared across replicas); missing or wildcard `trust proxy` (all requests count as the proxy, or
`X-Forwarded-For` is spoofable) changes rate-limit identity. Passport/JWT strategy: `ignoreExpiration: true`,
`algorithms` unpinned, a `validate()` returning the full DB row into `req.user`. ORM injection: Mongoose body
`{"password":{"$ne":""}}` on login; TypeORM query-builder string interpolation; `relations` query param loading
arbitrary relations; Prisma `$queryRawUnsafe` / interpolated `$queryRaw`; PostgreSQL syntax through any raw string
parameter. `@Body() body: any` leaves all of it unrevalidated.

## Validation

Record the route, framework/version, the token/role used, baseline owner response and the mutated request/response.
Framework-specific findings chain to `web-authz` (IDOR/role), `references/authorization.md` (mass assignment/BFLA),
`web-session` (JWT) and `references/websocket.md`. Requests that write state use a fixture and the `state-change` gate;
stop after one proof. Record negative controls (the handler independently denies, the mounted sub-app enforces the
same auth, the mock route 404s) alongside the positive pair.
