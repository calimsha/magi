# API Technology Landscape & Reconnaissance

## API Technology Landscape

REST, SOAP, GraphQL, gRPC, WebSocket (see `web-client-side`'s WebSocket section) each need distinct testing. Check recon output for REST vs GraphQL before committing to a REST-only plan.

**REST triage fundamentals**: URI = `scheme://authority/path?query#fragment` (fragment never reaches the server); methods map to CRUD (`GET` read, `POST` create, `PUT`/`PATCH` update, `DELETE` remove, `OPTIONS` lists allowed methods — quick method enumeration); `401` (unauthenticated) vs `403` (authenticated but forbidden). **Auth header patterns**: `Bearer
<token>` (OAuth2/JWT), `Cookie: name=value` (browser-session-backed),
`Basic <base64(user:pass)>` (weakest — credentials merely encoded, not encrypted, on every request).

## API Reconnaissance (WSTG-APIT-01)

Objective: enumerate every endpoint and parameter — documented, deprecated, and undocumented. Builds on `web-recon` with API-specific sources.

**Documentation discovery** — public APIs often publish an OpenAPI/
Swagger doc:
```bash
curl -s https://<TARGET>/api-docs
curl -s https://<TARGET>/swagger.json
curl -s https://<TARGET>/openapi.json
curl -s https://<TARGET>/.well-known/schema-discovery
```
`app-inputs` asks each web port the usual ones (`openapi.json`, `openapi.yaml`, `swagger.json`, `swagger/v1/swagger.json`, `v2/api-docs`, `v3/api-docs`, `api-docs`, `api/openapi.json`, `api/swagger.json`), at the root alone, and `app-inputs-as` asks them as the account. It asks the usual GraphQL paths for the schema too (`references/graphql.md`). The operations of an OpenAPI, a Swagger or a GraphQL one it was served are a `known endpoints, served/<path>` table of your brief, which the probes send, and the file is kept (`skill_ref('web-recon', 'input-tables')`). By hand: other names, every other prefix. Its one word list, `common.txt`, is not an API's: the API word lists below stay yours.
Older, unpublished, or leaked doc versions describe deprecated-but-live endpoints missing current fixes; seek those too. API directories (GitHub public-apis, APIs.guru, RapidAPI, Postman API Network) may hold more detail than the target's docs.

**From an observed route up to its root:** request each parent of a captured path (`/api/user/<you>` → `/api/user` →
`/api`) and read the error and the body: the root may list the routes or serve an interactive docs page. Try the
document names under every prefix that answers. A docs page's try-it form sends live requests: write and delete only
your own objects.

### Reading the spec as an attack surface

Parse the retrieved spec with `jq` and record every question below against a request:

```bash
jq -r '.servers[]?.url' spec.json                              # alternate bases
jq -r '.components.securitySchemes' spec.json                  # auth schemes in use
jq -r '.paths | to_entries[] | .key as $p | .value | to_entries[] |
  "\($p)\t\(.key)\t\((.value.security // []) | tostring)"' spec.json
jq -r '.paths | to_entries[] | .key as $p | .value | to_entries[] |
  select((.value.requestBody.content // {}) | has("multipart/form-data")) | "\($p)\t\(.key)"' spec.json
```

- **`servers[]`** may list staging, dev, internal or localhost bases alongside production. Each is a separate host to check against scope; a same-suite spec applied to a staging base often meets weaker auth and wider CORS.
- **Per-operation `security`**: `security: []` explicitly declares an operation unauthenticated; an operation inheriting the global block while its siblings override it is the one to try with each scheme removed. Compare declared scheme with what the handler accepts (cookie, key header, bearer).
- **Hidden operations**: FastAPI's `include_in_schema=False`, ASP.NET's `[ApiExplorerSettings(IgnoreApi = true)]`, Swagger `x-internal: true` and namespace-filtered routes exist in code and are callable but absent from the spec. Take the top-level path prefixes from the spec and fuzz `admin`, `internal`, `debug`, `test`, `health`, `metrics`, `status`, `config`, `flags` under each, with the documented version prefixes too; a route that answers 401/403/422 where a random path 404s is live.
- **Undeclared parameters**: the spec lists required and optional parameters, but the code behind a route usually parses additional ones. Once the route list is in scope, run `arjun` on each documented route (GET and POST) and compare hits with the spec.
- **Spec drift**: diff the path sets of every spec version and every host that serves a spec (`/openapi.json`, `/v2/openapi.json`, `/staging-openapi.json`, `/openapi.json?env=internal`, `/.bak`). Operations that survived from an older version rarely received the newer hardening; a stage spec on the production host over-discloses the real surface.
- **Embedded Swagger UI**: where `/docs` or `/swagger` is served, check whether it can load an arbitrary spec URL via a query parameter. A UI that renders an attacker-hosted spec lets you test it for stored XSS in the viewer without touching the API.
- **Write verbs on read paths**: for a documented GET resource, send POST/PUT/PATCH/DELETE with an empty or minimal body and compare to the GET's 405/404; frameworks that generate CRUD routes from one declaration often leave the write verb live without documenting it.
- **Saved examples**: Postman collections and their saved example responses are ready-made valid request bodies; feed them through the same authorization and injection checks as the live shapes.

### Credential-free SPA API recon

Split the work into static extraction from chunks and runtime observation of the requests the shell issues:

1. **Classify and harvest.** Take what the listing read of the scripts first (`inputs.tsv`, `q="seen=script"` and `q="seen=string"`; the scripts are files of its run); the build manifest and the lazy chunks the crawl did not follow are what is left. Fetch the entry document: an empty shell with hashed script tags is an SPA (a server-rendered form page is an MPA — spider it instead). Parse the script tags, then the webpack/Vite build manifest, and download every lazy chunk for the current build and for micro-frontend public paths. Extract endpoint-like paths and frontend routes from the chunks and source maps (`chunkmap.txt`, `api_static.txt`, `routes.txt`). If the regexes miss the target's path dialect, broaden them; never fetch chunks manually one at a time.
2. **Parameter reverse engineering.** Static paths rarely show parameter names. Anchor on a known path in the chunk and widen a byte window around it to locate the object that assembles the payload (`params`, `data`, `body`, `payload: {...}`), then follow the binding layer from the form/table component through its submit handler to the request (`Form.Item name=`, `getFieldsValue()`, `validateFields`, zod/yup schemas, `options` arrays). Note the transport per endpoint (`query`, `json`, `form`, `graphql`, `multipart`, path parameter, or an encrypted wrapper) and the interceptor fields added globally (`Authorization`, `X-Tenant-Id`, `sign`). For an encrypted body, hook the crypto function's inputs to record the plaintext payload before encryption.
3. **Find the three client auth gates.** The **render gate** decides a user is signed in (token key, cookie, store field); the **interceptor gate** redirects to `/login` on a response code; the **content gate** builds menus and permissions from one or more bootstrap APIs (`menu`, `permission`, `role`, `acl`, `routes`). Grep the chunks for those names and record the exact endpoints, response envelopes and field names in a page-side config.
4. **Mock the login gate and record outbound only.** Inject a document-start script that stubs the auth/permission/bootstrap endpoints with structurally correct success envelopes (and patches the not-logged-in response code), and returns empty success bodies for other API calls. The SPA then renders its post-login shell and modules, and fires the XHR/fetch/WebSocket calls those screens make. The backend's answers are irrelevant; the outbound request is the finding. Empty tables and blank modules are expected. Stub only the client-side gate: never submit real credentials or move on to exploitation in this pass.
5. **Restore the permission tree when modules stay blank.** Flat permission codes (`role_permissions`) and a tree endpoint (`permissions/all`, `getResultTree`, `userRouteAuth[CODE].url`, `routeMap`) usually have to agree for a route to mount. Extract the route map from the bundle, infer parent codes from prefixes, stub both the flat list and the tree, and cover every link in the map; rerun the harness and compare which module endpoints appear.
6. **Trigger matrix and required fields.** Record one sample per operation type per module — list first screen, search, advanced filter, create/edit, bulk/export/sort — and diff query/body/headers across samples to collect optional fields. After that, within scope, send incomplete requests and read validation errors (`field 'x' is required`, enum errors) to settle required vs optional; watch for `data`/`bizData`/`variables` wrappers. A field seen statically but never triggered stays "awaiting trigger"; never decide required versus optional from one runtime sample.
7. **Merge and report.** Combine static paths, runtime method/body/response shapes and parameter sets into one `METHOD /path [params] [static|runtime|both]` inventory, with per-field confidence: high = static callsite plus two consistent runtime samples; medium = static only or one runtime sample; low = error/response inference; awaiting trigger otherwise. Record coverage gaps (modules not rendered, encrypted bodies not hooked) as limits of the recon, not as absence of endpoints.

**Passive/OSINT discovery**: `robots.txt` for path hints; GitDorking
across the org's public repos (and employees' personal repos) for
leaked keys/configs/sample code that reveals endpoint shapes; Google
dorking (`site:"target.com" inurl:"/api"`, `inurl:apikey filetype:env`,
keywords `v1`/`api`/`graphql`); Wayback Machine for deprecated endpoints
that may still be live (`waybackurls`, `waymore`, `gau`).

**Active discovery via proxy/spider**: browse and spider the full app with test accounts at *every* privilege level (single-role spidering misses whole endpoint classes) — look for `/api/v1`, `/graphql`, or an `api.` subdomain pattern. Analyze captured requests for non-obvious parameters: headers that alter behavior, repeating URL segments that look like embedded params (dates, IDs — e.g. `/user/2026-10-03/profile`), structured JSON/XML values, extensionless trailing path segments, and any single path segment varying wildly across hundreds of requests (a strong signal it's a parameter, not a static route).

**JS bundle/source-map mining** — client code leaks the expected API surface, including endpoints the UI never exposes:
```bash
curl -s https://<TARGET>/static/js/main.js.map
curl -s https://<TARGET>/assets/app.js.map
```
Tools by approach: regex-based (JSParser, JSMiner, LinkFinder, JSpector)
vs AST-based (JSLuice — more thorough, survives code that regex misses).

A retrieved source map is the original client source. When large enough to audit rather than skim (a whole SPA, a bundled admin console), `code-audit-languages` `skill_ref('code-audit-languages', 'lang-node-ts')`
carries the client/SSR sink split and framework entry-point shapes.
General tooling: Uproot (Burp plugin, saves JS to disk for offline
analysis), ZAP/Burp OpenAPI import add-ons, Attack Surface Detector,
Param Miner (hidden/unlinked parameter discovery).

**Active fuzzing for undocumented endpoints**:
```bash
# Kiterunner: replays real API request shapes
mkdir -p /workspace/tmp && tar -xzf /opt/tools/kiterunner/routes-large.kite.tar.gz -C /workspace/tmp && kr scan https://<TARGET>/api -w /workspace/tmp/routes-large.kite --fail-status-codes 404,403
feroxbuster -u https://<TARGET> -w /opt/lists/seclists/Discovery/Web-Content/api/api-endpoints.txt
ffuf -u https://<TARGET>/api/FUZZ -w /opt/lists/seclists/Discovery/Web-Content/api/api-endpoints.txt -mc all -fc 404 -rate 20
```
Check `command -v kr` and that a scan against a known endpoint of the target returns it before relying on a silent run; if it fails or the tool is absent, use `feroxbuster`/`ffuf` seeded from OpenAPI documents (Burp/ZAP OpenAPI import) and JS-mined routes. A wordlist run is `noise`: state the rate.
API-specific wordlists: SecLists API section, GraphQL Wordlist, Assetnote.

**Host and version inventory** (feeds OWASP API9): enumerate `api*`, `*-api`, `dev`/`staging`/`sandbox`/`partner`/`mobile` hosts from certificate transparency and DNS (`skill_ref('web-recon', 'attack-surface-mapping')`), and version prefixes (`/v0` to `/v4`, `/beta`, `/internal`, `/legacy`) on every host. Record documented vs live; the older twins get the authorization tests: `skill_ref('web-api', 'owasp-api-top10')`.

**SOAP and WebSocket surfaces**: WSDL discovery and WS-Security envelopes are in `references/soap-ws-security.md`; the WebSocket handshake and per-engine probe matrix are in `references/websocket.md`, with CSWSH in `skill_ref('web-client-side', 'messaging-storage')`.
