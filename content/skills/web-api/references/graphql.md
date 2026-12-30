# GraphQL Testing (WSTG-APIT-99)

### Finding the endpoint

**Signal:** a path answers a bare `GET` with `Query not present` or `Must provide query string`, or the client sends
`query` fields to it.
**Test:** send the universal query, by `GET` and by `POST`, to `/graphql`, `/api/graphql`, `/graphql/v1`,
`/v1/graphql`, `/graphiql`, `/api` and each path that answered so:
```bash
curl -sG 'https://<TARGET>/api' --data-urlencode 'query={__typename}'
```
**Proof:** `{"data":{"__typename":…}}`.

### Introspection

The schema itself is queryable if introspection isn't disabled:
```graphql
query IntrospectionQuery {
  __schema { queryType{name} mutationType{name} types{...FullType} }
}
```
**Introspection refused by a text filter** (on `__schema{`): put an ignored token between the name and the brace
(newline, space, comma, or a `#` comment ended by a newline), as in `{__schema%0a{queryType{name}}}` in a URL or `\n` in
a JSON body, and try `GET` as well as `POST`.

`app-inputs` asks `/graphql`, `/api/graphql`, `/v1/graphql`, `/graphql/v1`, `/query` and each path it found that ends as one of
these for the schema, by `GET` and, where the scan policy's `probe` is not `off`, by `POST`; `app-inputs-as` asks as the
account. What one gave is a `known endpoints, served/<path>` table (`served as <account> at /<path>`), whose operations the probes send
(`skill_ref('web-recon', 'input-tables')`), and the file is kept in `described/`. Yours: another path, a filter to pass, the
fields of each type, and every operation asked as two accounts.

Any GraphQL testing tool generates the full fragment definitions. Visualize with **GraphQL Voyager** (ERD diagram, doesn't show mutations — use alongside a text introspection dump) or explore interactively with **GraphiQL**/**GraphQL Playground** if exposed (its presence in production is itself a finding).

**Field-suggestion schema leakage — works even with introspection
disabled**: many implementations (Apollo Server, `graphql-js`) return
"Did you mean...?" hints on a misspelled field name by default:
```graphql
query { userss { id } }
```
```json
{"errors":[{"message":"Cannot query field \"userss\" on type \"Query\". Did you mean \"users\"?"}]}
```
Iterating misspelled variants (`userss`, `usesr`, `usres`, ...) against a wordlist reconstructs the schema one suggestion at a time — **Clairvoyance** automates this. Disabling introspection alone is insufficient; field suggestions must be disabled separately (Apollo Server's `hideSchemaDetailsFromClientErrors` — v4+ only; pre-v4 needs a `formatError` workaround).

### Authorization

GraphQL enforces **no** authorization by default — it's entirely on the application/resolver layer. Once the schema is known (introspection or suggestion-leak), take queries returning sensitive/scoped data and test them **unauthenticated or under another identity's token**:
```graphql
query brokenAccessControl {
  myInfo(accessToken: "<TOKEN_YOU_DONT_OWN>", veterinaryId: 2) {
    id name dogs { name }
  }
}
```
If the response returns another identity's full data set despite the token/ID mismatch, resolver-level authorization is missing (BOLA/BFLA).

### Injection

Every injection class in `web-injection-sqli`/`web-injection-other`/`web-xss` applies, delivered via query argument instead of URL param. Custom scalar types (e.g. `DateTime`) are especially worth probing — they often lack the validation a built-in type gets:
```graphql
query sqli {
  dogs(namePrefix: "ab%' UNION ALL SELECT 50 AS ID, C.CFGVALUE AS NAME, NULL AS VETERINARY_ID FROM CONFIG C LIMIT ? -- ", limit: 1000) {
    id name
  }
}
```
An out-of-place value (JWT signing secret, config value) mixed into normal result rows confirms the injection. Point `sqlmap` at the GraphQL endpoint as with any injectable parameter once the vulnerable field is identified. Reflected values in error messages are also worth testing for XSS:
```graphql
query xss { myInfo(veterinaryId:"<script>alert(1)</script>", accessToken:"x") { id } }
```

### Denial of Service via Nested Queries

GraphQL's nested-object model can be walked recursively if the schema
has a cycle (e.g. Dog → Veterinary → Dog → ...), and nothing stops a
client from requesting extreme nesting depth or large `limit` values in
one request:
```graphql
query dos {
  allDogs(limit: 1000000) {
    veterinary { dogs { veterinary { dogs { veterinary { dogs { id } } } } } }
  }
}
```
⚠️ Confirm this is authorized before running anything beyond a minimally-nested proof — real DoS test.

### Batching Attacks

GraphQL natively supports sending multiple queries in one HTTP request:
```graphql
[
  {query: "<query 0>"}, {query: "<query 1>"}, {query: "<query n>"}
]
```
Batching bundles many otherwise rate-limitable/WAF-inspectable requests into a handful — useful for enumerating sequential/guessable IDs or brute-forcing credentials/MFA codes while evading per-request rate limiting:
```graphql
query {
  Veterinary(id: "1") { name }
  second: Veterinary(id: "2") { name }
  third: Veterinary(id: "3") { name }
}
```
Chain enumerated names/IDs from one batched query into a second targeting a more sensitive field (auth tokens, etc.).

### Query Denylist Bypass via Aliases

Any field can be renamed in the response via an alias (`alias: fieldName`) — this defeats naive denylists that string/regex-match the literal field name only in its "normal" position:
```graphql
# Blocked directly
query { adminUsers { id name email } }
# Same resolver, different label — some denylists miss this
query { s: adminUsers { id name email } }
```
For every query returning a blocked/restricted-query error, retry with an arbitrary alias prefix (`x:`, `s:`, `bypass:`) before concluding the restriction holds. Remediation: enforce authorization at the **resolver** level; never rely solely on matching raw query text for a field/operation name.

### Underlying-API Exposure

When GraphQL fronts a legacy REST API, check whether GraphQL-supplied parameters pass through without independent re-validation — `id=1/delete` might translate directly into `/api/users/1/delete`, and the backend call may execute with the *GraphQL layer's* authorization rather than the true caller's.

### Query cost limits (bounded proof)

Establish *whether limits exist* with cheap operations, not with a heavy query. Use `__typename`, which costs nothing server-side, to test structure limits, and measure one real field only when needed. Depth: nest a self-referential field 3, 5, 8, 12 levels and stop at the first rejection (record the limit; "none to 12" is enough). Aliases: send 10, 100, 1000 aliased `__typename` fields (`a1:__typename a2:__typename ...`) in one query and note the cap. Batch size: arrays of 1, 10, 100 operations. Field duplication and fragment cycles: send a query with a fragment spreading itself (spec-invalid; must be rejected at validation, not hang). Disabled-introspection servers still answer `__typename`. Record request count, time and size of each probe, stay within an agreed window and `noise`-gate anything above these steps. Pagination and resource caps beyond GraphQL: `skill_ref('web-api', 'owasp-api-top10')`, API4.

### Transport: GET, content types and CSRF

The GraphQL over HTTP spec allows `GET` for queries only and requires servers to reject mutations received over `GET`. Authentication carried by **cookies** plus any of the following is cross-site request forgery; authentication carried only in an `Authorization` header is not CSRF-able.

1. **Mutation over GET**: `curl -sG https://<TARGET>/graphql --data-urlencode 'query=mutation { __typename }'`. A harmless mutation operation must return an error such as "can only perform a mutation operation from a POST request" or `405`. Execution of a mutation by GET lets a cross-site `<img>`/link/navigation fire it (SameSite=Lax still sends cookies on top-level GET navigations). Confirm with one state-changing mutation on your own fixture (gate: `state-change`).
2. **Form and text content types**: resend an operation with `Content-Type: application/x-www-form-urlencoded` (`query=...&variables=...`) and with `text/plain` carrying the JSON body. These are CORS "simple" requests (no preflight), so acceptance with cookie auth is CSRF even for POST. A server that requires `application/json` (forcing a preflight), or Apollo Server's CSRF prevention (default on in Apollo Server 4; required header `Apollo-Require-Preflight`, `X-Apollo-Operation-Name`, or a non-simple content type) rejects these.
3. **CORS and cookies**: check `Access-Control-Allow-Origin`/`-Credentials` on the endpoint and `SameSite` on the session cookie (`skill_ref('web-session', 'cookies-fixation')`); the result of rows 1-2 matters only with cookie auth.
4. **Prove CSRF without a victim**: from a page on a different origin you control (a local file served from another port is enough), submit the form/GET with your own tester session in the same browser and show the mutation took effect on your own fixture. Methodology for the PoC form: `skill_ref('web-session', 'csrf-puzzling')`.
5. **GET responses and caches**: cacheable GET queries with authenticated data are a web-cache-deception candidate (`skill_ref('web-config', 'csp-cache')`).

### Subscriptions (WebSocket and SSE)

Detect via a `Subscription` type in introspection, a WebSocket at `/graphql`, `/subscriptions` or `/graphql/ws`, or `text/event-stream` responses (graphql-sse). Subprotocols: `graphql-transport-ws` (the `graphql-ws` library) and the legacy `graphql-ws` subprotocol (`subscriptions-transport-ws`, unmaintained).
```bash
websocat --protocol graphql-transport-ws wss://<TARGET>/graphql
> {"type":"connection_init","payload":{"Authorization":"Bearer <TOKEN_A>"}}
< {"type":"connection_ack"}
> {"id":"1","type":"subscribe","payload":{"query":"subscription { orderUpdated(userId: \"<B_ID>\") { id total } }"}}
```
(Legacy protocol: `{"type":"start","id":"1","payload":{"query":"..."}}`; confirm field names from introspection.) Tests, each with a control subscription to your own objects:
1. **Connection auth**: `connection_init` with no payload or an invalid token. `connection_ack` without credentials means authorization is deferred to each subscription; check that it then exists.
2. **Per-subscription authorization**: as A, subscribe with B's IDs or to a firehose event type (`orderCreated`, `messageAdded` without a filter). Events about B's objects arriving on A's stream are BOLA through a subscription: authorization applied to queries and mutations but not to the pub/sub filter.
3. **Authorization lifetime**: log out, revoke or downgrade the role of your own test account while a subscription is open; events should stop. A stream that outlives token expiry is a session-termination gap.
4. **Origin on the handshake**: the WebSocket handshake carries cookies; a missing `Origin` check is cross-site WebSocket hijacking: `skill_ref('web-client-side', 'messaging-storage')`.
5. **Resource limits**: open 5-10 subscriptions on one connection and a few connections; a missing per-connection cap is API4 evidence; do not open hundreds.

### Directives and hidden fields

- `@include(if:)` and `@skip(if:)` are executable directives the **client** supplies; they control the response shape, not authorization. Query a restricted field with `@include(if: true)` and via a variable (`$show: Boolean!`) to confirm the server's authorization does not depend on them.
- Custom schema directives (`@auth`, `@hasRole`, `@private`, `@internal`): list them with `{ __schema { directives { name locations args { name } } } }`. A directive on one type does not protect other paths to the same data. For each protected field, reach it through the Relay `node(id:)` interface, other types that return the same object, union/interface fragments (`... on User { email }`), connection `edges.node`, and `@deprecated` fields that still resolve. Same data returned over an unguarded path is a resolver-authorization gap.
- `@defer` and `@stream` (incremental delivery): request the protected field inside a deferred fragment; authorization must run for deferred parts too.
- Hidden-by-UI fields marked only in documentation or by omission from the client query are covered by the BOLA/field-level checks above.

### Automatic persisted queries (APQ) and persisted-query allowlists

APQ sends `extensions: {"persistedQuery":{"version":1,"sha256Hash":"<hex>"}}` (first call returns `PersistedQueryNotFound`; the client resends with `query` and the server caches it under the hash). APQ is a bandwidth optimization, not a security control; a *persisted-query allowlist* ("safelist", operations registered ahead of time) is one. Tests:
1. **Allowlist enforcement**: when the vendor documents an allowlist, send an arbitrary new `query` string, with no hash, with its correct hash, and with a wrong hash. Execution of an unregistered operation means the allowlist is not enforced (Apollo's enforcement returns `PERSISTED_QUERY_NOT_IN_SAFELIST`).
2. **Hash integrity**: the server must reject a `query` whose SHA-256 does not equal the supplied hash; storing it under the attacker-chosen hash would let one client poison what another client's hash resolves to.
3. **GET + CDN**: APQ is usually sent via GET so a CDN can cache it; check `Cache-Control`/`Vary` on authenticated responses (see transport item 5).
4. **Registration endpoints**: unauthenticated or low-privilege access to operation registries or publish APIs.

### Apollo Federation: subgraphs behind the gateway

A federated GraphQL endpoint exposes gateway-internal operations the schema usually does not show:
- `{ _service { sdl } }` returns the subgraph SDL (service name, all types and resolvers, including internal fields the gateway strips from public queries).
- `_entities(representations: [{__typename:"User", id:"…"}]) { ... on User { id email roles } }` materializes entities directly. Subgraph resolvers often omit the authorization the gateway applies, so a subgraph reachable directly (on its own hostname or path) may answer with richer data than the gateway.

Try `_service` and `_entities` on the gateway first, then on subgraph URLs found in the SDL (`@link`, `join__graph`, gateway config leaks) that fall within the scope item you own (`rules/core.md`). Use your own account's id and another account's id as a pair; a subgraph returning the other user's fields without the gateway's check is the finding. Record any discovered subgraph host outside your assignment without contacting it; it is not yours to test.

### `@oneOf` input types and cursor tampering

- An input type marked `@oneOf` requires exactly one field and rejects combinations; APIs that validate it only at the client accept zero or several fields, and error text often reveals which member reached a resolver. Probe with each member alone, two together, and none.
- Relay-style cursors (`after`, `before`, `first`, `last`) are often base64-encoded `arrayconnection:<offset>` or `id:<id>`. Decode them; a cursor that is an offset or a raw object id can be forged to skip filters or cross into another owner's connection. Compare a forged cursor naming another owner's id against the normal list response, and record the decoded value.

### GraphQL multipart uploads

GraphQL uploads use the multipart request spec: one `operations` part with the query and variables, one `map` object mapping multipart part names to variable paths, and one part per file (`{"0": ["variables.file"]}`). Send it with `curl -F`:

```bash
curl -s https://<TARGET>/graphql \
  -F 'operations={"query":"mutation($f: Upload!){ upload(file:$f){ url } }","variables":{"f":null}}' \
  -F 'map={"0":["variables.file"]}' \
  -F '0=@payload.png;type=image/png;filename=payload.png'
```

Probe: filename traversal (`../` in the multipart filename), Content-Type vs extension mismatch (SVG with `<script>` sent as `image/png`), an oversized upload against the resolver's limit, owner scoping on the returned URL, and whether served URLs carry `X-Content-Type-Options: nosniff`/`Content-Disposition`. Extension and parser checks belong to `skill_ref('web-business-logic', 'file-upload')`; `map` pointing into a non-file variable (`variables.user.role`) is a mass-assignment shape worth one probe (`skill_ref('web-api', 'authorization')`).

### WAF reshaping

When a WAF blocks a GraphQL body on its text, vary the encoding rather than the operation:
- comments and triple-quoted block strings (`"""…"""`) inside or around the query;
- aliases on sensitive fields (`pw: password`) so the literal name no longer matches;
- fragment splitting across the blocked token (`fragment a on User { e: email }`);
- variables instead of inline arguments (the blocked string moves to JSON values);
- transport and content type (`application/graphql`, `application/json`, form, GET with `query=`) and method override (`X-HTTP-Method-Override: POST` on a GET that carries a mutation).

Record which reshaping the WAF allowed and confirm the operation itself completed (execution result, not a 200 error envelope). A blocked query that never executes is not a bypass; a mutation that runs despite the WAF is.

Tools for these checks (`graphql-cop` and `graphw00f` are operator-provisioned: `command -v`): `graphql-cop` (CSRF, GET-mutation, alias/batch/depth checks in one run), `graphw00f` (engine fingerprint, which tells you the default introspection/suggestion/CSRF behaviour), InQL and GraphQL Raider in Burp, `websocat` for subscriptions. Confirm any tool's finding by hand before reporting.

Also: ZAP's GraphQL add-on, GraphQLer.
