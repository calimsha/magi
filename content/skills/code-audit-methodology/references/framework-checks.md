
# Code Audit Framework Checks — Laravel, Symfony, Django, FastAPI/Starlette

Scope/ROE and severity caveats: see `code-audit-methodology`.

The `code-audit-languages` references list entry points and sinks; this is the **decision procedure** for each
framework's own security configuration, as ordered reads. A proof is taken where the spine puts it, and a local instance, when one is used, runs in its
**production** configuration (`references/dynamic-verification.md`). Next.js, whose risk is version-gated, is
`references/next-rsc-advisory-triage.md`. The calibration, evidence and completion section below covers every framework.

## Scope

- Laravel, Symfony, Django, FastAPI/Starlette here; Rails, ASP.NET (Core and Framework), Node (Express, NestJS, Fastify) → `references/framework-checks-rails-aspnet-node.md`
- For each: the map to build first, ordered checks, safe proof
- Secrets each framework signs or encrypts with → `references/framework-secrets.md`
- Session/CSRF settings → `references/session-csrf-review.md`; token verification → `references/crypto-token-validation.md`

Three habits apply everywhere. **Read the configuration the deployment loads** (production `.env`,
compose/Helm env, `*.prod.*`), not the development default. **Frameworks are ordered**: the first matching
rule, middleware order or nearest decorator decides, so list rules in file order with line numbers before
judging one. **A framework default you cannot find switched off is not proof it is on**: the lockfile
version sets the default.

## Laravel

Map first: `composer.lock` (`laravel/framework` version; `facade/ignition`/`spatie/laravel-ignition`;
`laravel/telescope`, `laravel/horizon`, `laravel/sanctum`), `bootstrap/app.php` (Laravel 11+) or
`app/Http/Kernel.php`, `routes/*.php`, `app/Policies`, `app/Providers`. `php artisan route:list --json`
boots the application: local instance only, with a throwaway `.env`.

1. **Route to middleware.** For every route group list its `middleware([...])`. Routes outside the
   `auth` group, `Route::withoutMiddleware`, `Route::any`/`match`, `Route::fallback`, and resource routes
   (`Route::resource` declares seven actions) are the census rows without a gate. False positive: a
   public route that authenticates inside the handler (`Auth::check`) — read the handler.
2. **Authorization is opt-in per action.** A controller action with no `$this->authorize(...)`,
   `Gate::authorize`, `->can(...)` route middleware or `authorizeResource()` in the constructor serves
   any authenticated user. Also: a `FormRequest::authorize()` that `return true;`
   (`rg -n -A3 'function authorize' app/Http/Requests`: the generated stub returns `false`, so a `true` was
   typed), a Policy `before()` that returns `true` for a role, `Gate::before` granting by role. IDOR shape:
   `Model::find($request->id)` with no `where('user_id', ...)`/policy (`references/authz-mechanism-mapping.md`).
3. **Mass assignment.** `$guarded = []`, `Model::unguard()` in a provider, `fill`/`create`/`update`
   given `$request->all()`, `forceFill`, and `$fillable` that names `role`, `is_admin`, `team_id`,
   `user_id`. Decide by what the *model* owns, not by the controller.
4. **Signed URLs.** Generation (`URL::signedRoute`, `temporarySignedRoute`) is not the control; consumption
   is: the route needs the `signed` middleware or a `hasValidSignature()` call that aborts. Read
   `hasValidSignatureWhileIgnoring([...])` (ignored parameters are unauthenticated input), a link
   minted for a low-privilege purpose that a high-privilege route also accepts, and a missing expiry on
   `signedRoute`. The signature key is `APP_KEY` (→ secrets).

5. **Queues and jobs.** A job payload is `unserialize`d by the worker; the queue is a trust boundary
   (anything that can write to Redis/SQS/the `jobs` table runs object injection). `SerializesModels`
   re-fetches by id with no ownership check. Handlers run with no principal (`references/entrypoints-async-operational.md`).
6. **Debug and admin surfaces.** `APP_DEBUG=true` in the production configuration; Ignition before 2.5.2
   (`facade/ignition` in `composer.lock`) with debug on is CVE-2021-3129, unauthenticated RCE; `/telescope`, `/horizon`, `/_debugbar`
   reachable, gated by `Gate::define('viewTelescope', fn () => true)` or an email allow-list.
   Telescope's default gate allows the `local` environment only: read what the gate returns.
7. **`encrypt()`/`decrypt()`, `APP_KEY`.** `decrypt()` of a caller value is `unserialize` (CVE-2018-15133 was
   exactly this for `X-XSRF-TOKEN`, Laravel through 5.6.29;
   `skill_ref('code-audit-languages', 'lang-php')`).
   The key's exposure path is the finding → `references/framework-secrets.md`.
8. **CSRF.** `validateCsrfTokens(except: [...])` / `$except`; Sanctum SPA mode → `references/session-csrf-review.md`.

Safe proof: `php artisan serve` or the project's compose file with `APP_ENV=production`,
`APP_DEBUG=false`; two seeded users; IDOR = user B fetches user A's record id (control: user A fetches it).

## Symfony

Map first: `composer.lock` (`symfony/security-bundle`, `api-platform/core`), `config/packages/security.yaml`,
`config/packages/framework.yaml`, `config/routes*`, `src/Security/Voter`, `.env` / `.env.local`.
`bin/console debug:router` and `bin/console debug:config security` boot the kernel: local only.

1. **`access_control` is first-match-wins.** List the entries top to bottom: only the first that matches the
   request is enforced.
   Findings: a broad `PUBLIC_ACCESS` or `IS_AUTHENTICATED_ANONYMOUSLY` entry above a specific one; a
   `methods:`/`ips:`/`host:` option making an entry match less than intended; `^/admin/` missing `/admin`;
   and a request that matches **no** entry, which is then unrestricted unless the controller guards it.
2. **Firewalls are first-match too.** `security: false` on a `pattern` (a firewall without security
   serves that path anonymously), a `/api` firewall `stateless: true` with no authenticator, `lazy: true`
   delaying authentication to first use.
3. **Voters and the decision strategy.** The default `access_decision_manager` strategy is `affirmative`:
   **one granting voter wins** over any number of denying voters, and `allow_if_all_abstain` is `false`. Read every
   voter's `supports()` (a permissive `supports()` that returns true for any subject) and
   `voteOnAttribute()`: a role check with no ownership check on the subject
   (`return in_array('ROLE_ADMIN', ...)` for `EDIT`), and a voter that returns `true` as the default
   branch. `isGranted('ROLE_X')` checks the role; `isGranted('EDIT', $post)` checks the object: grep the
   former where the latter was needed.
4. **Controller-level.** `#[IsGranted]` on the class versus the method; `denyAccessUnlessGranted` called
   *after* the entity is fetched and acted on; `#[MapEntity]`/ParamConverter loading by id with no
   ownership scope; `$repo->find($id)` global.
5. **API Platform and serializer.** Each `#[ApiResource]` and each `operations: [...]` entry needs its own
   `security:` expression; an operation with none is public. Serializer groups absent on write
   (`denormalizationContext`) bind every property; `allow_extra_fields: true` on a form type.
6. **CSRF.** Form types with `'csrf_protection' => false`; non-form POSTs that never call
   `isCsrfTokenValid()` → `references/session-csrf-review.md`.
7. **Environment and secret.** `APP_ENV=dev`/`APP_DEBUG=1` in a deployed `.env`; `/_profiler` and `/_wdt`
   reachable; `framework.fragments` (`/_fragment`) enabled; `APP_SECRET` in the tree
   → `references/framework-secrets.md`.
8. **Twig and expressions.** `|raw`, `{% autoescape false %}`, `#[IsGranted(expression: ...)]` and
   `#[Route(condition: ...)]` built from request data, `Process` with a concatenated command.

Safe proof: `APP_ENV=prod` with the project's server; request each `access_control` row's path
anonymously and as a low-privilege user; the matching row's expectation is the control.

## Django

Map first: `settings.py` as the deployment loads it (`DJANGO_SETTINGS_MODULE`, `settings/prod.py`),
`urls.py` includes, `requirements*.txt`/lock (Django and DRF versions; Django 5.0 removed `PickleSerializer`).

1. **Settings sweep.** `DEBUG`, `ALLOWED_HOSTS = ['*']`, `SECRET_KEY` literal or in the repo,
   `SECRET_KEY_FALLBACKS` (a retired key still **verifies** signatures until removed), `MIDDLEWARE` without
   `SecurityMiddleware`/`CsrfViewMiddleware`, `SESSION_ENGINE`/`SESSION_SERIALIZER`, `CSRF_TRUSTED_ORIGINS`
   wildcards, `PASSWORD_HASHERS` with a weak hasher first, DRF `DEFAULT_PERMISSION_CLASSES` unset (**DRF
   defaults to `AllowAny`**) and `DEFAULT_AUTHENTICATION_CLASSES`.
2. **View protection.** Every URL maps to a view; for each: `@login_required`/`permission_required`,
   `LoginRequiredMixin`/`PermissionRequiredMixin` — the mixin must be **leftmost** in the bases, or it is
   skipped; DRF `permission_classes`. The admin route (`admin.site.urls`) and its custom `ModelAdmin`
   `has_*_permission` overrides.
3. **Object-level authorization in DRF.** `has_object_permission` runs only through `get_object()` /
   `check_object_permissions()`: a `get()` that does `Model.objects.get(pk=...)` skips it. A
   `get_queryset` returning `.all()`, `ModelViewSet` exposing `destroy`/`update` that were not intended,
   `@action` methods with the class-default permission, serializers with `fields = '__all__'` and no
   `read_only_fields` for `is_staff`/`owner`.
4. **ORM and filter lookups from the request.** `filter(**request.GET.dict())` and `filter(**kwargs)` with user
   keys let a caller traverse relations and probe fields (`owner__password__startswith=`); `order_by(request.GET['sort'])`
   is a sort oracle over any reachable field; `.extra()`, `RawSQL`, `.raw()`, `cursor.execute(f"...")`
   are the SQL sinks (`web-injection-sqli`). For `django-filter`, read each `FilterSet.Meta.fields`:
   `'__all__'` or a broad field list exposes unintended columns and relation traversals
   (`?username__icontains=`), and an `OrderingFilter` without `ordering_fields` whitelisted lets `?ordering=`
   sort by any model field and probe relations. Read the deployed filter backend list per view.
   A bound `ModelChoiceFilter` whose queryset is the unfiltered default lets a caller select another
   tenant's or user's object.
5. **Open redirect and output.** `HttpResponseRedirect(request.GET['next'])` without
   `url_has_allowed_host_and_scheme`; `mark_safe`, `|safe`, `{% autoescape off %}`.
6. **Host header.** `request.get_host()`/`build_absolute_uri()` into password-reset links: protected only
   when `ALLOWED_HOSTS` is exact and `USE_X_FORWARDED_HOST` is understood.
7. **Signed values.** `signing.dumps/loads` with the default salt, `loads` without `max_age`, the
   password-reset token generator (derived from `SECRET_KEY` and user state) → `references/crypto-token-validation.md`,
   `references/framework-secrets.md`.
8. **Webhooks.** `@csrf_exempt` on a receiver is correct only with signature verification inside
   (`references/entrypoints-async-operational.md`). Uploads → `references/upload-pipelines.md`.
9. **ASGI identity headers.** On ASGI deployments, header names reach `request.META` with underscores and the server normalises hyphens and underscores differently from WSGI, so a proxy-injected identity header and one a client sets directly can collide. Check the installed Django branch against the current security-release notes and only treat the collision as a finding where the deployment trusts a proxy-injected identity header (or a middleware reads one) and the client can reach the origin with the alternate spelling.
10. **GeoDjango spatial lookup input.** Follow attacker-supplied spatial lookup strings and dictionaries through to `GDALRaster`: a driver may use them to cause server-side requests or write files. Inputs from admin changelist filtering and from custom filter APIs count as well; direct assignment to a model field is a different path and needs a separate trace.
11. **Channels / WebSocket consumers.** A consumer that accepts a connection without the HTTP session/auth parity, derives a group name from user input, or skips origin validation on the handshake serves any client that can reach the socket. Check the consumer's `connect`/`receive` for the same ownership checks the HTTP view has, and that the authentication middleware wraps the consumer in the routing (`AuthMiddlewareStack` or a custom one that rejects).

Safe proof: `DEBUG=False`, the production settings module, `manage.py runserver --insecure` or the
project's gunicorn command, with a throwaway database; DRF IDOR = token of user B on user A's `pk`.

## FastAPI / Starlette

Map first: the lockfile and installed versions (`fastapi`, `starlette`, `pydantic`, `uvicorn`/`gunicorn`), the app factory (`FastAPI(...)`) and every router registered with `include_router` (`prefix`, router-level `dependencies`, `include_in_schema`), the middleware list in `add_middleware` order, `app.mount` sub-apps, and the `Depends`/`Security` graph per route. `app.routes` lists routes the schema may hide. This is the white-box read; black-box probes are in `skill_ref('web-api', 'framework-fastapi-nestjs')`.

1. **Route and dependency map.** List every route, its router and the dependencies collected from app → router → route, in registration order; dependencies are additive and a router included without the auth dependency leaves every route under it open. `include_in_schema=False` hides a route from `/docs` and `/openapi.json` and changes nothing about enforcement. Add a route to an existing router and check whether the route-level decorator replaced rather than extended the router dependencies.
2. **Authentication dependency.** `OAuth2PasswordBearer` / `HTTPBearer` only extract the token string; the route or dependency must verify signature, `exp`, `iss` and audience and load a user. A `Depends(get_current_user)` that returns the token, a decoded-unverified claims dict, or a truthy value is not authentication. `Depends(get_current_user)` does not enforce security scopes — only `Security(get_current_user, scopes=[...])` does, and only against a security scheme that declares scopes; a route using `Depends` where its siblings use `Security` silently accepts any valid token. A router-level dependency is the usual place a new route misses: list routes registered outside the protected router.
3. **Authorization per object.** Path/query/body IDs must be scoped to the authenticated principal; a dependency that loads an object by ID and lets any authenticated user reach it is the IDOR shape. A tenant header (`x-tenant-id`) read into the dependency must match the principal's membership. `BackgroundTasks` run after the response with no request context: a task that receives a stored ID or a dump of the request must re-check ownership when it executes.
4. **Pydantic models.** `model_config = ConfigDict(extra="allow")` (or default `extra` changed on a base model) lets a client inject fields the handler or an ORM `**payload` later uses (`role`, `ownerId`, `tenantId`); check which fields an extra payload can add. Coercion (`transform`) turns `"true"`/`1` into booleans, `""` into `None`, and listed values into other types; a union or `Annotated[...]` model may accept a shape that reaches the lax branch; nested models without their own validation annotation, and arrays not validated per element, pass the parent check.
5. **Proxy headers and Host.** `ProxyHeadersMiddleware` with a wildcard or absent trusted-host boundary rewrites `request.client` and `request.url` from `X-Forwarded-For`/`X-Forwarded-Proto` supplied by any client; require a network boundary. Missing `TrustedHostMiddleware` leaves `request.url`/absolute links (password reset, redirects) attacker-controlled by `Host`. Compare `request.url` reconstruction against the route that matched (a malformed `Host` can change the reconstructed URL without changing routing).
6. **Mounted sub-apps and middleware.** `app.mount("/admin", sub)` gives the sub-app its own middleware stack: parent `add_middleware` (CORS, trusted host, auth dependency) does not wrap it, and an auth dependency on the parent router does not run. List every mount and test the same request at the mount and at a top-level route.
7. **Starlette request parsing.** `request.form()` has distinct URL-encoded and multipart parsers, each with its own limits; a bound set on one may not apply to the other. Determine whether an upload crossing the memory-to-disk spool threshold stalls the event loop. Resolve the Starlette version independently of FastAPI and check current advisories for the installed build before relying on a parser, path-based authorization or URL/Host parsing issue.
8. **Serialization and cross-links.** `response_model` on every route; a handler returning an ORM object or `dict` without one serializes every column (Pydantic response models with `extra="allow"` do not filter). Template rendering, uploads, SSRF fetches and WebSocket per-message auth are the same sink checks as other frameworks: `references/upload-pipelines.md`, `skill_ref('web-injection-ssrf', 'detection-vectors')`, `skill_ref('web-xss', 'context-payloads')`.

Safe proof: run the app in its deployment shape (uvicorn behind the real proxy or direct, `root_path` correct) with a throwaway database; pair each route in the schema with an anonymous, user A and user B request; for a mounted app or unauthenticated route the control is the protected top-level route. `403`/`422` is not proof of a 200; use side-by-side status and body.

## Calibration, evidence, completion

- **Known-positive.** Per framework, plant the shape in a scratch fixture (a route above the auth
  middleware, an `access_control` entry that shadows a later one, a `LoginRequiredMixin` in the wrong
  position, an `authorize()` returning `true`, `skip_before_action :authenticate_user!`) and confirm the
  sweep or semgrep rule fires (`references/model-packaging-calibration.md`, the calibration harness).
- **Caller-side evidence.** For each candidate, the declaration (`path:line`), the rule that governs it
  (the ordered list you built), and the sink it reaches; a configuration finding without a reachable
  entry point is hardening.
- **Impact** is the principal that gains access (anonymous, any user, another tenant) to what data or
  action; **safe proof** is the request pair above, with its negative control.
- **Done** when the map of each framework layer is recorded (`record_map`), every ordered list is
  written out with line numbers, and every candidate carries its control result or is dropped with the reason.

## Next steps

- Secrets these frameworks sign with, and what to do with one you found → `references/framework-secrets.md`
- Rails, ASP.NET, Node (Express, NestJS, Fastify) → `references/framework-checks-rails-aspnet-node.md`
- Next.js / React Server Components → `references/next-rsc-advisory-triage.md`
- Mapping every enforcement point and the gate census → `references/authz-mechanism-mapping.md`
- Exploitation → `web-authz`, `web-injection-sqli`, `web-injection-deserialization`
