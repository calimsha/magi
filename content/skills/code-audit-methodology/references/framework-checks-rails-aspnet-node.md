
# Code Audit Framework Checks — Rails, ASP.NET, Node (Express, NestJS, Fastify)

Scope/ROE and severity caveats: see `code-audit-methodology`.

The second half of `references/framework-checks.md` (Laravel, Symfony and Django, the three
habits that apply everywhere, and the calibration, evidence and completion section all live there). A proof is taken where the spine puts
it, and a local instance, when one is used, runs in its **production** configuration
(`references/dynamic-verification.md`).

## Scope

- Rails, ASP.NET (Core and Framework), Node (Express, NestJS, Fastify)
- For each: the map to build first, ordered checks, safe proof

## Rails

Map first: `Gemfile.lock` (`rails`, `devise`, `pundit`/`cancancan`, `rack`), `config/routes.rb` /
`rails routes`, `ApplicationController`, `config/environments/production.rb`, `config/initializers/`.
`skill_ref('code-audit-languages', 'lang-ruby')` holds the sink list and the brakeman invocation.

1. **The filter chain.** `ApplicationController`'s `before_action :authenticate_user!` and every
   `skip_before_action` below it (`rg -n 'skip_before_action|skip_forgery_protection'`); an `if:`/`unless:`
   on the callback; controllers that inherit `ActionController::API` (no CSRF, no sessions by default) or
   `ActionController::Base` directly instead of `ApplicationController`.
2. **Scoping.** `Model.find(params[:id])` versus `current_user.models.find(params[:id])`; a Pundit
   `authorize` present but `policy_scope` absent on `index`, or `verify_authorized`/`verify_policy_scoped`
   after-actions missing (without them a forgotten `authorize` fails silently).
3. **Strong parameters and nested attributes.** `permit!`; `permit(:id, ...)` inside
   `accepts_nested_attributes_for` children lets a caller re-parent **another user's** child record by id;
   `where(params[:filter])` with a hash param is condition injection (`filter[admin]=true`).
4. **Active Storage.** The routes it mounts are public by default and serve any blob by signed id; to put
   them behind application authentication set `config.active_storage.draw_routes = false` and route
   through your own controller. Read: whether `signed_id`s are generated with `expires_in:`, whether the
   direct-upload endpoint is reachable by anyone, and `content_type` handling (`references/upload-pipelines.md`).
5. **Redirects and rendering.** `redirect_to params[...]` with `allow_other_host: true` (Rails 7.0+ refuses
   other hosts by default); `render params[:template]`; `send_file params[:path]`.
6. **Errors and config.** `config.consider_all_requests_local = true` in production, `web-console`,
   `better_errors` outside `development`, `config.force_ssl`, `config/master.key` or `secrets.yml`
   committed, `cookies_serializer` → `references/session-csrf-review.md`, `secret_key_base` →
   `references/framework-secrets.md`.
7. **Devise.** Custom `sign_in` without `reset_session`, `config.paranoid`, `confirmable` bypass via
   an unconfirmed email change, `reset_password_within`, `config.stretches`, token authentication gems.
8. **Callbacks and race.** `find_or_create_by` without a unique index (`references/concurrency-races.md`).

Safe proof: `RAILS_ENV=production` against a throwaway database with `SECRET_KEY_BASE` set to a test
value; IDOR = second seeded user on the first user's id, control through the scoped route.

## ASP.NET (Core, and Framework `System.Web`)

Map first: `*.csproj` (target framework sets defaults; `PackageReference` versions), `Program.cs` /
`Startup.cs`, `appsettings*.json`, controllers, `web.config` for Framework. `skill_ref('code-audit-languages', 'lang-dotnet')` has the sinks.

1. **Pipeline order is the authorization map.** `UseRouting` → `UseCors` → `UseAuthentication` →
   `UseAuthorization` → endpoints. `UseStaticFiles` placed before authentication serves files with no
   check; `UseAuthorization` without `UseAuthentication` authorizes an anonymous principal; CORS after
   authorization breaks preflights and tempts a global `AllowAnyOrigin().AllowCredentials()`.
2. **What happens with no attribute.** Without `AuthorizationOptions.FallbackPolicy` (e.g. `RequireAuthenticatedUser`),
   an endpoint with no `[Authorize]` is **anonymous**; `DefaultPolicy` applies only where `[Authorize]` is
   present. `[AllowAnonymous]` anywhere in the endpoint's metadata wins over `[Authorize]`. `RequireClaim("role")`
   with no allowed values passes on the claim's mere existence. Several authentication schemes: `[Authorize]`
   uses the default scheme only unless `AuthenticationSchemes` is set.
3. **Authentication setup.** `AddJwtBearer` → `TokenValidationParameters` (`references/crypto-token-validation.md`),
   `RequireHttpsMetadata = false`, `MapInboundClaims`; cookie options (`references/session-csrf-review.md`).
4. **Data Protection.** Keys persisted where (`PersistKeysToFileSystem`, Redis, blob), `SetApplicationName`
   shared across apps; the key ring signs and encrypts auth cookies, antiforgery tokens and every
   `IDataProtector` payload → `references/framework-secrets.md`.
5. **Binding and data access.** Over-posting (`skill_ref('code-audit-languages', 'lang-dotnet')`) plus `[BindNever]`, `[JsonIgnore]`, and
   `JsonUnmappedMemberHandling.Disallow` on newer targets; EF `Find(id)` with no tenant/owner filter;
   global query filters (`HasQueryFilter`) defeated by `IgnoreQueryFilters()` in a path an unprivileged
   caller reaches.
6. **Antiforgery.** `AddControllers` does not enable it, `AddControllersWithViews` does; minimal APIs and
   `[IgnoreAntiforgeryToken]` → `references/session-csrf-review.md`.
7. **Framework `web.config`.** `<authorization>` rules are ordered (an `<allow users="*"/>` before a
   `<deny users="?"/>`); `<location path=...>` carve-outs; `<machineKey>` with literal keys
   (→ secrets); `<customErrors mode="Off">`, `<compilation debug="true">`; `trace.axd`/`elmah.axd`
   handlers reachable without authorization (`references/error-handling-logging.md`).
8. **Environment.** Run under `ASPNETCORE_ENVIRONMENT=Production`: the developer exception page and
   Swagger registered under `IsDevelopment()` are absent there, and findings that exist only in
   Development are not findings.

Safe proof: `dotnet run --no-launch-profile` with `ASPNETCORE_ENVIRONMENT=Production` against throwaway
data (`skill_ref('code-audit-languages', 'lang-dotnet')` for the build); anonymous versus authenticated request per endpoint row.

## Node: Express, NestJS, Fastify (and Koa)

Map first: `package.json` + lockfile (`express`, `@nestjs/*`, `fastify`, `passport`, `prisma`, `typeorm`,
`mongoose`), the file that builds the app (`app.ts`, `main.ts`), the order of `use`/`register` calls.

1. **Order is the authorization map (Express/Koa).** List every `app.use`, `router.use`, route and
   `app.param` in file order with line numbers. A route registered **before** `app.use(auth)` is open; a
   `router.use(auth)` covers only that router; an `auth` mounted on `/api/admin` does not cover
   `/api/admin-export`. Query parsing: the extended parser (`qs`) turns `a[b]=c` into objects, which
   reach database drivers as operator objects (`web-injection-sqli`, NoSQL).
2. **NestJS.** A global guard via `APP_GUARD` versus per-controller `@UseGuards`; guards execute global →
   controller → method, so a handler added later without `@UseGuards` when its siblings have it is open; a
   `@Public()`-style decorator is only safe when the guard reads its metadata through `Reflector` and returns
   `true` *only* then. The metadata key must match: a decorator setting `role` while the guard reads `roles`
   leaves `getAllAndOverride` returning `undefined`, which the guard's default branch usually allows. A guard
   written for HTTP (`ExecutionContext.switchToHttp()`, `getRequest()`) returns `true` early on a WebSocket
   or RPC context — check `canActivate` switches on context type and test the same operation over each
   transport the app enables. `ValidationPipe` registered globally with `whitelist: true` and
   `forbidNonWhitelisted: true` (without them a DTO type is decoration and extra properties pass through);
   `@ValidateNested()` without `@Type(() => ChildDto)` never validates the nested object, `@IsArray()` without
   `@ValidateNested({ each: true })` never validates elements, `@ValidateIf()` and validation groups skip
   fields by payload shape, and a `@Param('id')` without `ParseIntPipe`/`ParseUUIDPipe` passes a string to the
   ORM. `NODE_ENV=production` still leaves the Swagger path list reachable if the setup is not gated by
   environment — read the `SwaggerModule.setup` call.
   *Serialization and cache:* without `ClassSerializerInterceptor` (or an equivalent response mapper),
   `@Exclude()` is decoration and password hashes, MFA secrets and internal IDs serialize; eager relations
   expose whole graphs. A `CacheInterceptor` whose cache key draws no identity (route path only, no user/
   tenant) serves one principal's response to another: request as user A, then anonymous on the same path.
   *Transports:* `@WebSocketGateway` does not inherit HTTP guards; `@UseGuards` must be on the gateway or the
   message handler, auth deferred to `handleConnection` lets the socket connect and send before checks, and
   `@SubscribeMessage` handlers need per-message authorization and room checks. `@MessagePattern`/`@EventPattern`
   handlers in a microservice transport usually have no guards and may not run the HTTP `ValidationPipe`: if
   the transport (Redis/NATS/Kafka) is reachable, a message reaches the handler with no HTTP auth.
   *Rate limiting, CRUD and JWT:* `@SkipThrottle()` on auth/OTP endpoints, in-memory throttler storage
   (resets on restart, not shared across instances), and missing or wildcard `trust proxy` (all requests
   count as the proxy, or `X-Forwarded-For` is spoofable). `@nestjsx/crud`-style generators expose
   `createMany`/`updateMany` bulk paths that bypass per-entity checks and accept `filter`/`sort`/`join`/
   `select` query parameters. Passport/JWT strategy: `ignoreExpiration: true`, `algorithms` unpinned, a
   `validate()` returning the full DB row into `req.user`. `@Body() body: any`.
3. **Fastify.** Hooks (`addHook('onRequest', auth)`) apply to the plugin's encapsulation scope: routes
   registered in a sibling plugin are not covered unless the plugin is wrapped with `fastify-plugin`.
   Per-route `schema` with `additionalProperties: false`.
4. **The `undefined` filter.** An ORM treats an `undefined` filter value as no filter. Prisma takes
   `undefined` as "do nothing",
   and TypeORM `findOne`/`findOneBy({ id: undefined })` returns an arbitrary first row on versions
   that accept it: `where: { userId: req.session.userId }` with an unauthenticated request, or
   `{ id: req.params.id }` after a typo, authorizes everything. Grep `where: {` and `findFirst(` whose value
   is a request or session read, and confirm it at the pinned version, where the spine puts the proof.
5. **Passport and strategies.** `passport.authenticate('jwt', { session: false })` present per route; a
   strategy callback calling `done(null, user)` before the check; `ensureLoggedIn`-style helpers that
   only test `req.user` truthiness.
6. **CORS, proxy, rate limiting.** `cors({ origin: true|reflect, credentials: true })`; `trust proxy`
   absent (the rate limiter sees the proxy's address for everyone) or `true` (it trusts a spoofable
   `X-Forwarded-For`).
7. **Errors.** The default Express handler prints the stack unless `NODE_ENV=production`
   (`references/error-handling-logging.md`).
8. **Sessions and CSRF** → `references/session-csrf-review.md`; tokens → `references/crypto-token-validation.md`;
   uploads (multer, busboy, formidable) → `references/upload-pipelines.md`.

Safe proof: `NODE_ENV=production` with the project's start script against throwaway data; the middleware
list from step 1 is the oracle, so probe the first route above the auth line anonymously and one below it
as the control.

## Next steps

- Known-positive calibration, caller-side evidence, impact and the completion criterion for these frameworks → `references/framework-checks.md`, "Calibration, evidence, completion"
- Secrets these frameworks sign with, and what to do with one you found → `references/framework-secrets.md`
- Next.js / React Server Components → `references/next-rsc-advisory-triage.md`
- Mapping every enforcement point and the gate census → `references/authz-mechanism-mapping.md`
- Exploitation → `web-authz`, `web-injection-sqli`, `web-injection-deserialization`
