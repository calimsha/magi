# Access Control — Authorization Bypass, Privilege Escalation, IDOR

## Bypassing Authorization Schema (WSTG-ATHZ-02)

Objective: confirm access control is enforced server-side for every request — unauthenticated, horizontal (same role, different identity), and vertical (different role).

**Unauthenticated access** — request the protected resource directly, no login:
```bash
curl -s -o /dev/null -w "%{http_code}\n" https://<TARGET>/admin/dashboard
```
**Start from the table.** `access.tsv` holds what each account and nobody got of the records another account's pages listed: start at its `owner's` lines, then `differs` (`artifact_query`; `skill_ref('web-recon', 'input-tables')` § access.tsv). Yours by hand: an identifier no page linked, every change, past a line `logged out`, and what lives in a browser; across many endpoints ffuf/gobuster/Burp Intruder, and ZAP's Access Control Testing add-on or Burp's AuthMatrix/Autorize replay every request as every role.

Account setup for the tests below: registering a second or per-role account is `state-change` and a self-created account is recorded with `record_cred` `test_account: true` and `fixture: "fx-N"` (when it comes into use: `rules/core.md` §2, `account`); cleanup per `skill_ref('web-identity', 'provisioning')`. Spoofed-IP lockout-counter tests are `noise` and can lock a real victim out.

**Horizontal bypass** — two accounts, same role:
```
1. Register/obtain two same-role users, keep both sessions live.
2. For every sensitive request, swap the session cookie/token from
   user A to user B while keeping A's object parameters unchanged.
3. Vulnerable if B's session gets A's data or successfully acts on A's data.
```
```http
POST /account/viewSettings HTTP/1.1
Cookie: SessionID=ATTACKER_SESSION

username=example_user
```
If the response contains `example_user`'s data despite the attacker's own session cookie, that's lateral (horizontal) access.

**Vertical bypass / admin functions** — same technique, using a
lower-privileged session against an admin-only endpoint:
```http
POST /admin/addUser HTTP/1.1
[normal admin session replaced with a non-admin one]

userID=fakeuser&role=3&group=grp001
```
Confirm not just that the request "succeeds" at the HTTP layer, but that the created/modified object is actually usable afterward (a fake-200 that silently no-ops is a false positive).

**Resource-to-role binding** — e.g. files uploaded to a career-form S3
bucket: as a normal user, try to directly access/modify/delete another
role's resource location.

**Header-based access-control bypass** — some apps/frameworks honor non-standard headers that override the routed URL; dangerous when access control is enforced by a fronting component (reverse proxy/WAF) based on URL path rather than by the app itself:
```bash
# Detect support: 404 on a fake path via the header confirms it's honored
curl -s -i https://<TARGET>/ -H "X-Original-URL: /donotexist1"
curl -s -i https://<TARGET>/ -H "X-Rewrite-URL: /donotexist2"
# If confirmed, request an allowed path normally but smuggle the real
# (blocked) target in the header:
curl -s -i https://<TARGET>/allowed-path -H "X-Original-URL: /admin"
```
**A header the front end adds**: for a page open to local or internal users only, send `TRACE` on it (or find an error
or debug page that prints request headers) and compare with what you sent. Send a header added on the way
(`X-Custom-IP-Authorization: <your address>`) yourself with `127.0.0.1`: it works where the front end does not
overwrite it.

**Method**: replay the refused action as `GET` with the parameters in the query, as `PUT`, or
with an invented verb (`POSTX`: a "missing parameter" answer instead of "unauthorized" suggests the check was skipped),
on your own accounts, since the action may run; its effect is the proof. Override headers:
`skill_ref('web-config', 'methods-headers')`.

**`Referer` as the check**: an admin sub-action refused to your session: replay it on your own account with `Referer:`
set to the admin page's URL.

Also test IP-restriction bypass via forwarding headers, particularly for admin panels gated to "local network only":
```bash
curl -s -i https://<TARGET>/admin -H "X-Forwarded-For: 127.0.0.1"
# also try: X-Forward-For, X-Remote-IP, X-Originating-IP, X-Remote-Addr, X-Client-IP
# values: 127.0.0.1, localhost, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16
# adding a port sometimes helps dodge edge WAF pattern matching: 127.0.0.4:80
```


## Privilege Escalation (WSTG-ATHZ-03)

Objective: manipulate a request/parameter/condition to gain more privilege than intended, vertical (higher role) or horizontal (another identity at the same level).

**Group/role parameter manipulation**:
```http
POST /user/viewOrder.jsp
groupID=grp001&orderID=0001
```
Try altering `groupID` to a group the current user doesn't belong to.

**Role or flag in a cookie** (`Admin=false`, `role=user`, a base64 or JSON profile): change it and reload the refused page.

**Hidden-field profile manipulation** — a returned form carrying a role
claim client-side:
```html
<input type="hidden" name="profile" value="SysAdmin">
```
Tamper the value and resubmit — reveals whether the role is re-validated server-side or just trusted from the client.

**Condition-value manipulation** — legacy protocols return status as a value inside a response blob (e.g. a `PVValid` field in a pipe/backtick-delimited response); flipping an embedded error flag from `-1` to `0` can flip perceived auth state if the client trusts it.

**IP-based trust manipulation** — `X-Forwarded-For` spoofing (above) where IP drives lockout counting or access decisions.

**Vertical bypass, formalized as a matrix test**: register at each role,
hold sessions for two roles concurrently, replay a higher-role request
using the lower-role session identifier — vulnerable if the response
matches the legitimate higher-role response (not just a non-error status).
```
Role table example (banking app):
Administrator: Full Control + Delete
Manager:       Modify, Add, Read + Add
Staff:         Read, Modify + Modify
Customer:      Read Only
```
A customer session reaching `deleteEvent` (admin-only) and getting the real success payload = vulnerable; the usual root cause is authorization enforced only in the UI (hidden menu items) with **no server-side check on the endpoint**.

**URL traversal past auth checks**:
```
/../.././userInfo.html
```
And for gray-box: if the access-control check does a partial/substring URL match (`startswith()`/`endswith()`/`contains()`/`indexOf()` instead of exact match), encoding tricks or extra path segments can slip past the check while the routing layer still resolves to the real protected page.

### Authorization enforced only in a framework or proxy layer

When a route's protection lives in one layer (Next.js `middleware.ts`, an ingress/API-gateway rule, a servlet filter or `access_control` rule keyed on a path) and the handler itself trusts that the layer ran, any request that reaches the handler without the layer is an authorization bypass. Identify the layer from the fingerprint, then test the *layer boundary*, not the handler:

1. **Direct handler reach**: the same resource through a path form the layer does not match: trailing slash, case change, a matrix parameter `;param` (also on a segment before the one the check looks for: `/api/web;x/footer` where `/api/web/footer` gets `401`, since a filter that compares text misses it and the router drops `;x`), encoded `%2f`/`%2e`, double slash, an alternate route alias, an API version prefix, `.json`/format suffix, or the origin address behind the gateway (`skill_ref('web-recon', 'attack-surface-mapping')` for origin discovery). Control: the unmodified protected URL is rejected for the same session.
2. **Internal-request markers**: frameworks use headers to tag their own internal subrequests. Next.js releases before the fixed versions in CVE-2025-29927 skip middleware when an external client sends `x-middleware-subrequest` with the middleware name; version range, probe, controls and the hosting caveats are in `skill_ref('web-config', 'framework-debug-python-ndays')` §7. Treat the same family generally (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, `X-Middleware-*`) as inputs a front proxy must strip.
3. **Handler-level re-check**: for each route that passed step 1 or 2, confirm whether the handler also checks identity and role. Middleware skipped plus handler rejecting is not a finding; middleware skipped plus data returned is, and the data returned for *your own* tester account is the whole proof.
4. **A second selector**: a request that names a page and also a service, action or event parameter (Tapestry's `service`) may run a protected handler behind a public page: `skill_ref('code-audit-methodology', 'authz-mechanism-mapping')` § A second selector names another handler.

Cite the advisory's fixed version in the report; record "version-vulnerable, fix unverified" when only the version, not the behaviour, was checked.

## Insecure Direct Object References — IDOR (WSTG-ATHZ-04)

Objective: find every place a user-controlled value directly references an object (DB row, file, function/menu item), then swap it for an object the current user shouldn't reach. Use 2+ accounts each owning distinguishable objects.

```
# DB record via parameter
https://foo.bar/somepage?invoice=12345          → try another user's invoice ID

# Operation targeting a parameter-referenced account
https://foo.bar/changepassword?user=someuser    → try a different username

# File system resource
https://foo.bar/showImage?img=img00011          → try another user's image ID
                                                  (often chains with path traversal, WSTG-ATHZ-01)

# Application functionality gated by an ID
https://foo.bar/accessPage?menuitem=12          → try menu items outside the
                                                    current user's visible set
```
The reference may be split across parameters or embedded in a composite token; adjust the swap accordingly.

An unguessable ID is no check: take the other account's ID from where the application shows it (author links, comments,
member lists, shared URLs, list responses, JavaScript, sitemap), then swap it.

Read the whole answer to a swapped ID. A redirect or refusal may still carry the object in its body (`curl -i`, no
`-L`), and an account form may prefill a password or key behind dots (read the HTML). A secret found is recorded, and
used only behind `cred-use`.

**IDOR expansion knobs and hidden filters**: `fields`, `include`, `expand`, `projection`, `with`, `select` and `populate` frequently bypass serializer/resolver authorization and return a related or protected object through the same id — test each knob with a value naming a foreign relation. Undocumented filter parameters widen the surface: run `arjun -u <url>` (and `-m POST`) against a list/search endpoint to surface `include_deleted`, `as_user`, `owner_id`, `tenant_id`, then call the endpoint with each. Time-based identifiers (UUIDv1, ULID, Snowflake) may be predictable inside a time window; record the candidate ids you derived rather than enumerating offline beyond the engagement's rules. Batch endpoints (bulk update/delete/import) sometimes validate only the first element: put a foreign id mid-array and compare with an all-owned control. Duplicate keys in raw query strings (`id=1&id=2`) and JSON bodies (`{"id":1,"id":2}`), alternate scalar types, boundary values (`0`, `-1`, max int), case variants (`userId`/`userid`) and path-like traversal in file ids are all swap shapes to run per endpoint. An authorization denial that returns an empty array/null for a foreign object is a silent-enforcement control: compare with the owner's view before concluding the endpoint is unprotected.
