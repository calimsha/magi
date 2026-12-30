# API Authorization Flaws — BOLA, Excessive Data Exposure, BFLA

## Broken Object Level Authorization — BOLA (WSTG-APIT-02)

Objective: confirm the API verifies the requested *object* belongs to (or is permitted for) the authenticated caller; the API form of IDOR (`web-authz`).

```bash
# Baseline as account A
curl -s -H "Authorization: Bearer $TOKEN_A" https://api.target/users/123/profile
# Swap only the object ID, keep A's own token
curl -s -H "Authorization: Bearer $TOKEN_A" https://api.target/users/124/profile
```
Set up two real accounts, each owning distinguishable resources (e.g. a purchase order), and cross-test: does B's session reach A's order by ID substitution alone? Test **every** HTTP method per endpoint: `POST`/`PUT`/`PATCH`/`DELETE` on another user's object are often less guarded than the read path.

**Bulk-access variant**: does a list endpoint meant to return only the
caller's own items leak everyone's?
```
GET /api/users   → should return only the caller's record, not the full table
```
**GraphQL variant** — same BOLA logic, just expressed as a query
argument instead of a URL segment:
```graphql
query { user(id: "124") { name, email } }
```

**Classifying the result**: `200 OK` with another user's object data is the vulnerability; a secured endpoint returns `401`/`403`. Inconsistent enforcement across endpoints is a systemic gap. Remediation: explicit ownership check on every object access, RBAC, least privilege, non-sequential identifiers.

## Excessive Data Exposure (WSTG-APIT-03)

Objective: the API serializes the whole backend object and relies on the *client* to filter.

**Direct UI-vs-response diff**:
```bash
curl -s -H "Authorization: Bearer $TOKEN" https://api.target/users/me | jq 'keys'
```
Compare the full key list against what the corresponding profile page renders. This response against a UI showing only name+email is the finding:
```json
{"id":12045,"name":"Alice","email":"alice@x.com","password_hash":"$2b$12$...",
 "role":"admin","ssn":"123-45-6789","api_key":"sk-...","last_login_ip":"10.0.3.47"}
```

**Coverage beyond the profile endpoint**: list endpoints return the same full object per item; embedded objects (an order embedding a full customer + payment object) leak more than the primary resource; debug-adjacent error responses leak stack traces, DB schema, config values.

**Cross-privilege-level testing**: does a low-privilege user's request for the same resource ID return the same rich object as an admin's? Does an unauthenticated request still return data? Compare the *field set* by caller, not just accessibility.

**Mass assignment cross-check** — same technique as `web-injection-other`'s Mass Assignment section, on write endpoints: submit extra fields beyond what the UI form sends (`role`, `is_admin`, `account_status`) and see if the server binds them.

**GraphQL-specific exposure**: the schema can expose fields the default
UI query never requests but that remain fully queryable:
```graphql
{ __type(name: "User") { fields { name type { name } } } }
```
```graphql
{ user(id: "123") { name email passwordHash apiKey role } }
```
If introspection is disabled, chain into the GraphQL section's field-suggestion-leak technique to enumerate field names anyway.

**Source map check** (response-shape leakage):
```bash
curl -s https://<TARGET>/static/js/main.js.map
```
A `sourcesContent`-bearing map shows which fields the frontend expects, including fields the current UI build doesn't render.

## Broken Function Level Authorization — BFLA (WSTG-APIT-04)

Objective: whether a *function* (usually an entire admin-only endpoint) is reachable by a caller whose role shouldn't permit it, independent of the object targeted.

```http
POST /api/admin/deleteUser
Authorization: Bearer <regular_user_token>

{ "userId": "12345" }
```
A regular user's token successfully hitting an admin-only mutation endpoint is the core finding. Enumerate admin/role-differentiated endpoints first (`/api/admin/*`, `/api/user/withdrawFunds`, anything that promotes/demotes/deletes): the `inputs.tsv` of each account holds what it saw. `app-access` has asked, as the lower account, two GET requests of each kind the higher account's pages alone listed: read the `owner's` lines of `access.tsv`. Replay by hand, with the lower-privilege token, what a script alone names, each input marked `not probed`, and what only a browser shows.

**HTTP method variation**: test every documented and guessed method against every sensitive endpoint; a `GET`-only privileged endpoint may accept `PUT`/`DELETE`/`PATCH` from a lower-privilege caller.

**A method the client never sends** (listed in `Allow` by `OPTIONS` or a `405`): send it empty, set the
`Content-Type` the error demands, send `{}`, then add each field named as missing and correct each type. The empty request may already act: write to your own object, or note the value and restore it (gate:
`state-change`), and send `DELETE` only to an object you created. A price, role or status your role can set this way is
the finding.

**GraphQL variant**:
```graphql
mutation { deleteUser(id: "12345") { success } }
```

`200 OK` on a restricted function from a low-privilege token = vulnerable; inconsistent enforcement = systemic gap. Remediation: centralize authorization (uniform middleware/decorator), not per-endpoint checks.
