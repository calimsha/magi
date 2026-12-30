# Thin-Coverage Platforms — Okta, Auth0, Cloudflare, Chef Automate, Serverless Framework, Supabase, Vercel

Operator-provisioned tools used here: check `command -v curl jq python3 aws`; vendor CLIs only if installed. If a required tool is missing, hand back its exact prerequisite; workers do not install it (`rules/core.md` §5).
Other branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `cicd-methodology`.
Past the first reads, work from the vendor's current documentation and its security-advisory feed for the deployed version, and hand back what is missing instead of improvising.

Common rules:
- Using any token, API key or session found in a repository, pipeline or log is `cred-use` (`rules/core.md` §2); the token and everything it returns are evidence files (`rules/core.md` §8). Read-only list/get calls only; no create, modify, rotate or delete on a client tenant without the `state-change` gate.
- Reading a **secret value** (an environment variable, a stored credential) is credential collection: list names, types and scopes first; read values only where the authorisation covers it and write them to evidence files.
- A key that is *designed* to be public (a publishable key, an anonymous client key) is not a finding by itself; the finding is what it can reach.
- Advisory check: hand the product, exact version (or tenant release channel) and where it was read to the `cve` helper (a handler gives it these; other roles hand the fingerprint back). A matching advisory is a lead until its precondition is checked.

## Okta (identity provider)

An Okta admin compromise cascades to every application that trusts the tenant, including AWS/Azure/GCP federation and SaaS single sign-on.

| Check | How (read-only) | Decides |
|---|---|---|
| Tenant fingerprint | `curl -s https://<org>.okta.com/.well-known/okta-organization` (org id, cell, pipeline/engine); `curl -s https://<org>.okta.com/.well-known/openid-configuration` (issuer, endpoints) | which tenant and which Okta generation you are talking to; which federations trust this issuer |
| Admin-API token | with an authorised token: `curl -s -H "Authorization: SSWS $TOKEN" https://<org>.okta.com/api/v1/api-tokens` | which API tokens exist, who owns them, their network-zone restriction |
| Admin surface | `/api/v1/users/<id>/roles` for known admins, `/api/v1/apps`, `/api/v1/idps`, `/api/v1/zones` | number of super administrators, which apps and IdPs trust the tenant, whether tokens are bound to network zones |
| Sign-on and MFA policy | `/api/v1/policies?type=OKTA_SIGN_ON`, `/api/v1/policies?type=MFA_ENROLL` | rules that skip MFA by network zone or app, weak factors allowed, enrollment gaps |
| Audit trail present | `/api/v1/logs?limit=5` | whether the tenant logs what a finding will need as evidence (also a defensive observation) |

Hybrid and on-prem pieces continue elsewhere: the Okta AD agent's configuration/DPAPI secrets and Kerberos-delegation login abuse → `skill_ref('ad-methodology', 'credential-access')` and `skill_ref('ad-methodology', 'kerberos')`; a fake SAML IdP or signature
weaknesses at a relying party → `skill_ref('web-authz', 'saml')`; federation into clouds → `skill_ref('cloud-aws-methodology', 'federation')`, `skill_ref('cloud-azure-methodology', 'hybrid-sync-auth-paths')`. Okta publishes security advisories at `trust.okta.com/security-advisories/`: tenant-side issues are fixed by the vendor,
so the finding set is configuration and agent versions.

## Cloudflare

| Check | How (read-only) | Decides |
|---|---|---|
| Token validity and scope | `curl -s -H "Authorization: Bearer $CF_API_TOKEN" https://api.cloudflare.com/client/v4/user/tokens/verify` | the token is live; then `GET /accounts`, `/zones` show what it reaches |
| Account members and 2FA posture | `GET /accounts/<id>/members` | role spread, members without 2FA, ex-employees |
| Pages projects | `GET /accounts/<id>/pages/projects` — `deployment_configs.*.env_vars` lists variable names/types (secret values are not returned) | secrets-in-plaintext-variables vs secret variables; linked repository and build command (a pipeline surface: `references/github-actions.md`) |
| Workers exposure | `curl -s https://<worker>.<account-subdomain>.workers.dev/` for the default hostname after a custom route was added | workers.dev URL still reachable beside the custom domain, bypassing WAF/Access rules attached to the custom route |
| R2 CORS | `aws s3api get-bucket-cors --bucket <b> --endpoint-url https://<account-id>.r2.cloudflarestorage.com` (R2's S3-compatible API) | wildcard origins with credentials-bearing methods |

Continue: stolen Cloudflare tokens and DNS control → domain-takeover / DNS-record abuse is `web-config`; Workers code that handles secrets → `code-audit-methodology`.

## Auth0 (identity provider)

Auth0 is a multi-tenant identity service; the tenant configuration (callbacks, allowed origins, application grants, Rules/Actions) and each downstream API's token validation are separate failure surfaces. A correctly configured Universal Login does not help an API that accepts any signed token.

| Check | How (read-only unless stated) | Decides |
|---|---|---|
| Tenant and client discovery | Capture the `authorize` URL (`https://<tenant>.auth0.com/authorize?client_id=...&audience=...&scope=...`) or custom domain; read the app config/JS bundles for `auth0-js`, `@auth0/auth0-spa-js`, `auth0-react`; `curl -s https://<tenant>/.well-known/openid-configuration` and `/.well-known/jwks.json` | which tenant, which APIs (`audience`) and scopes the app requests; the token endpoint, issuer and signing keys |
| Callback/origin matrix | Test the `redirect_uri` against the app's Allowed Callback URLs and `post_logout_redirect_uri` against Allowed Logout URLs; test `Origin` against Web Origins; probe wildcard entries (`https://app.tld/*`, `http://localhost:*`) and native custom schemes (`com.app://callback`) with a tester account | open redirect or code theft to an attacker origin; a wildcard that a subdomain takeover can claim (`web-config` takeover) |
| API resource-server enforcement | Call each API with a tester token for a *different* API (its own `audience`), with the `scope`/`permissions` stripped or reduced, and with a token from another client; inspect the API's claims check | whether the API validates `aud`/`iss`, requires its own `scope` or RBAC `permissions`, or accepts any valid Auth0 token; an ID token (for `client_id`) presented as an API access token |
| Signing and token settings | Check the ID/access token headers and the application's signing algorithm; confirm the API pins RS256 and the tenant JWKS, rejects `alg: none`/HS-confusion, and checks `exp`; test an old token after logout/revocation | downstream signature and lifetime enforcement; refresh-token rotation disabled and long-lived refresh tokens |
| Rules and Actions | Inventory Rules, Hooks and Actions that execute on login, token issuance, pre/post-registration; trace every claim written from `user_metadata`/`app_metadata`, every MFA check, denial, and account-linking decision during any Rules→Actions migration; inspect Management API scope for reading rule code | role injection from self-editable metadata; a migrated Action that mutates `event` data expecting it to deny or require MFA (enforcement must call `api`, mutations do not propagate across Actions); hard-coded secrets in rule source |
| Management API and M2M | Search CI logs, repos, browser bundles and artifacts for client credentials with Management API scopes; with an authorised token: `GET /api/v2/users?per_page=1`, `GET /api/v2/clients`, `GET /api/v2/grants` | leaked M2M credentials, over-scoped apps (`delete:users`, `update:users_app_metadata`), user enumeration, offboarding gaps; Management API called from a browser |
| Organizations (B2B) | With one user in Org A and one in Org B: use Org A's token against Org B's resources; check that the API binds `org_id` from the token, that invitations only accept allowed email domains, and that membership is re-read after a role change | cross-organization data access; invitation-domain bypass |
| MFA and grant paths | Test Legacy ROPG (`grant_type=password`) against a password-only account, the Management API, and a step-up action; compare remembered-browser cookies and recovery-code endpoints; check signup/registration Actions for disposable-email blocking and role self-assignment | password-grant tokens skipping Universal Login MFA; MFA not required for high-risk apps; recovery-code brute force |
| Custom database scripts | When a custom database connection is configured, review the login/`get_user` script for SQL injection in the username lookup, excessive profile fields returned to Auth0, and hard-coded credentials or weak hashing | script injection and credential disclosure from the custom connection |

Account-takeover checks: a reset token still usable after redemption; sensitive actions allowed before the address is verified; password change with no re-authentication; social identity linking on an unverified matching email. Token claim layout (permissions, `scope`, `org_id`, roles namespace), OpenID/OAuth flow tests and JWT header attacks belong to `web-authz` (`oidc`, `oauth-*`) and `web-session` (`tokens-hsts`); do not re-run them here. Evidence names the tenant configuration setting (Rule/Action, application callback list, API RBAC) that produced the decision and the authorize → callback → API request chain; a callback that rejects every probe or a Management API `app_metadata` that is admin-write-only is a negative result.

## Chef Automate

A gRPC-Gateway REST backend. SQL injection has been reported against it, so the deployed version is the first question: read it from the product/UI (or the operator), then run the advisory check against Progress's Chef security advisories with the `cve` helper. A matching advisory is verified in a lab instance of the same version, not on the target. Chef-managed nodes' secrets (data bags, node attributes) are `internal-methodology` post-exploitation once a node is owned.

## Serverless Framework (serverless.com)

| Check | How | Decides |
|---|---|---|
| Hierarchy and config | `serverless.yml`/`serverless.ts` (`org`, `app`, `service`, `provider`, `plugins`, `custom`) in the repository | which organisation/app the pipeline deploys to; which plugins run code at deploy |
| Credential in the pipeline | search pipeline config and logs for `SERVERLESS_ACCESS_KEY`, `~/.serverless` credentials, AWS keys passed to `serverless deploy` | a leaked access key = deploy rights across the org's apps (`cred-use`) |
| Deploy identity | `provider.iam`/`role` and the CloudFormation role the deploy assumes | blast radius of a poisoned deploy; chain into `skill_ref('cloud-aws-methodology', 'build-deploy')` and `skill_ref('cloud-aws-methodology', 'serverless-containers')` |
| Pipeline poisoning | who can change `serverless.yml`/plugins and what triggers `serverless deploy` | PPE class (`SKILL.md` taxonomy) with cloud deploy credentials |

## Supabase (Postgres + Auth + APIs)

Tell: `https://<ref>.supabase.co`, an `apikey` header (also found in JS bundles: grep for `https://[a-z0-9]+\.supabase\.co` and `eyJ...` JWT-shaped strings). The **publishable/anon key** is meant to be in clients; what matters is what row-level security (RLS), PostgREST, RPC and Storage let that role do. The **`service_role`/secret key** bypasses RLS and is the high-severity credential.

Key formats: legacy keys are JWTs (`role: anon`, `authenticated`, `service_role`), decoded locally to read the `role` claim. The newer key type is random-looking rather than a JWT: a `sb_publishable_` prefix marks a public client key, `sb_secret_` a secret key whose `service_role` privileges skip RLS; decoding it as a JWT is meaningless. Minting fresh keys leaves the old legacy ones active: after a migration, test whether the old `anon`/`service_role` JWT is still accepted (reading the project's key settings and checking with a controlled request). A 401 seen when a request comes from a browser does not mean the secret key was revoked: the browser restriction relies on `User-Agent` and leaves direct server-side calls working. Asymmetric signing keys appear at `/auth/v1/.well-known/jwks.json`. For custom validators, check that issuer and algorithm are pinned and that keys retired by a rotation are no longer accepted, measuring how long caches keep them through response headers and SDK configuration.

```bash
# Surface inventory (read-only; keys are evidence files)
curl -s "https://<ref>.supabase.co/rest/v1/" -H "apikey: $ANON"                                 # PostgREST root: exposed tables/views (OpenAPI document)
curl -s "https://<ref>.supabase.co/rest/v1/<table>?select=*&limit=1" -H "apikey: $ANON" -H "Authorization: Bearer $ANON"
curl -s "https://<ref>.supabase.co/auth/v1/settings" -H "apikey: $ANON"                         # enabled providers, open sign-up
curl -s "https://<ref>.supabase.co/storage/v1/bucket" -H "apikey: $ANON" -H "Authorization: Bearer $ANON"   # public/listable buckets
curl -s "https://<ref>.supabase.co/graphql/v1" -X POST -H "apikey: $ANON" -H "Content-Type: application/json" -d '{"query":"{__schema{queryType{name}}}"}'   # pg_graphql introspection
```
*Using* a `service_role` key against the tenant bypasses RLS: `cred-use` plus a decision point; decode it locally first to prove the class without using it. A table that returns rows to the anon role with personal data is the RLS finding; a table that returns nothing with RLS on is the control working. Open sign-up (`/auth/v1/settings`) plus permissive `authenticated` policies is the second-order case (creating a test user is a `state-change`: use a provisioned test account).

**Principals.** Test one request per row with the same headers, then swap: `apikey: <anon>` alone (unauthenticated; no `Authorization`); user A and user B tokens from `POST /auth/v1/token?grant_type=password` (`{"email":...,"password":...}`) or magic link; any premium/admin UI role; and `service_role` only if leaked. `Authorization` binds the user identity; `apikey` identifies the project and is not a user — an Edge Function or RLS policy that trusts `apikey` as identity is a bug regardless of which key it sees.

**RLS anti-patterns and probes.** RLS is enabled per table; a missing policy, a policy written for the wrong verb, or a policy that trusts a client column is the whole class. Check each anti-pattern against each principal:

| Anti-pattern | Probe |
|---|---|
| `auth.uid() IS NOT NULL` as the only read policy | Any authenticated user reads every row; compare user A vs B counts |
| Forgot UPDATE/DELETE/INSERT policies | Read works, write doesn't (or vice versa); run read and all three writes per table |
| Policy trusts a client-supplied column (`owner_id`, `tenant_id` in payload) | Send the foreign value in the query or body; filter a foreign id |
| Missing tenant constraint on a tenant-shaped table | `?org_id=eq.<other_org>` and `?tenant_id=eq.<other_tenant>` with a single user's token |
| List policy looser than the per-document read | Compare list with a filter against the single-row fetch |
| PostgREST filters applied before RLS / joins | `Prefer: count=exact`, `or=(...)` disjunction and embedded relations can leak rows or counts |

```bash
# Read probes (same pattern for each table discovered from /rest/v1/)
curl -s "https://<ref>.supabase.co/rest/v1/orders?select=*&owner_id=eq.OTHER_UID" -H "apikey: $ANON" -H "Authorization: Bearer $TOKEN_A"
curl -s "https://<ref>.supabase.co/rest/v1/secrets?select=*&org_id=eq.OTHER_ORG" -H "apikey: $ANON" -H "Authorization: Bearer $TOKEN_A"
curl -s -I "https://<ref>.supabase.co/rest/v1/users?select=*" -H "apikey: $ANON" -H "Authorization: Bearer $TOKEN_A" -H "Prefer: count=exact"   # Content-Range count
curl -s "https://<ref>.supabase.co/rest/v1/orders?select=*&or=(org_id.eq.MINE,org_id.is.null)" -H "apikey: $ANON" -H "Authorization: Bearer $TOKEN_A"
```
A count that differs per principal, or an `or=`/`ilike` filter that returns another tenant's rows, is the leak even when a plain `select` returns nothing.

**Write probes** (each is a state change: gate, fixture, clean up). PATCH a foreign row (`-X PATCH .../users?id=eq.FOREIGN_UID` with `Prefer: return=representation` focusing one harmless column), DELETE a foreign row, and POST an order with another user's `owner_id` or a privilege column (`is_admin`, `role`). Confirm the row's post-state under the owning principal, then restore or remove the fixture. A failed write when the read succeeds is the missing UPDATE/DELETE/INSERT policy.

**PostgREST filters and headers.** Learn the operators so one probe covers the whole table: `eq`, `neq`, `lt`, `gt`, `in.(a,b)`, `ilike.*x*`, `is.null`, `not.is.null`, `or=(...)`, `and=(...)`, `select=*,profile(*)` (embedded relations overfetch), `Prefer: return=representation` (echo writes), `Prefer: count=exact|planned|estimated`, and `Accept-Profile`/`Content-Profile: <schema>` to select a schema. Embedded relations can expose a related table's rows when the relation resolver is not checked against the caller; `select=*,*` and nested relations are separate probes.

**RPC (`/rest/v1/rpc/<fn>`).** A `SECURITY DEFINER` function runs under its definer's privileges, which is usually the owner of the table; unless the function itself validates the caller, RLS does not apply to it. Probe: call as anon (no `Authorization`); call as User A with a foreign `user_id`/`org_id` in the arguments; pass `NULL` where an equality check expects a value; pass an array where the signature expects a scalar to test coercion. An unpinned `search_path` on a definer function is a privilege-escalation vector (it resolves unqualified objects from schemas the caller controls). An RPC that returns rows for a foreign id is the finding with the body and the principal recorded.

**Storage.** Buckets are `public` or private and are gated by storage policies. Probe public read (`/storage/v1/object/public/<bucket>/<path>`), authenticated read (`/storage/v1/object/authenticated/<bucket>/<path>`), list (`POST /storage/v1/object/list/<bucket>` with `{"prefix":"","limit":1000}`), and a signed URL captured as User A replayed as User B or past its expiry. Served-content-type, `nosniff`/`Content-Disposition` and filename/path-confusion checks are the upload families in `skill_ref('web-business-logic', 'file-upload')`; apply them to a test object in an authorised bucket and clean it up.

**pg_graphql parity.** `/graphql/v1` uses pg_graphql over the same Postgres schema and RLS layer, with a different query shape. Introspect it, fetch the same rows via REST and GraphQL as the same principal, and test nested relations and global node IDs for overfetch: when REST denies a relation while GraphQL returns it — or the reverse happens — the two surfaces disagree about the policy. See `web-api` `graphql` for the general probe matrix.

**Realtime.** Channel authorization and the `phx_join`/`postgres_changes` frames are in `skill_ref('web-api', 'websocket')` (Phoenix / Supabase Realtime).

**Edge Functions** (`https://<ref>.functions.supabase.co/<fn>`) are Deno workers often initialised with `service_role`. Common gaps: trusting the `apikey` header as identity; not verifying `Authorization` (or verifying the signature without `aud`/`iss`/`exp`); CORS wildcard with credentials or reflected `Authorization`; fetching an attacker-supplied URL server-side (SSRF; metadata probe); service-role credentials leaking in error traces; secrets in logs. Probe with no auth and with `Authorization`, with a foreign resource id in the body, and with a URL field pointing at an internal destination; compare the decisions. The platform's `verify_jwt` setting is a gate, not user identity: a publishable key passing it does not make the caller a signed-in user, and `verify_jwt=false` does not make a function public if the handler checks a secret key itself or validates a webhook signature — trace which mode the function uses (`@supabase/server` auth helpers or custom verification) before reporting. A function that re-derives tenant from the JWT and rejects the foreign id is working.

**GoTrue and tokens.** Tokens in `localStorage` are an XSS-to-account-takeover chain (`web-session`); swapping `apikey` for a leaked `service_role` defeats RLS; a refresh token may never be rotated (try replaying one in a second session); magic-link/OTP flows get the standard OAuth checks (`web-authz`). Replay an expired token, another audience's token and another project's token against custom endpoints and Edge Functions to see whether `aud`/`iss`/signature are pinned.

**Blind/differential enumeration.** `Prefer: count=exact` exposes counts when row reads are denied; Storage signed-URL timing or length differs for valid vs invalid tokens; an RPC's different error shapes reveal table and column names; generic validator and cache oracles are `skill_ref('web-error-handling', 'oracles')`. Record the request, principal, status and the observed delta; a difference that only reflects an intentionally public catalog/collection is not a finding.

## Vercel

| Check | How (read-only, authorised token) | Decides |
|---|---|---|
| Identity and teams | `curl -s -H "Authorization: Bearer $VERCEL_TOKEN" https://api.vercel.com/v2/user`; `/v2/teams` | whose token it is, which teams/projects it reaches |
| Projects and linked repos | `/v9/projects` (name, framework, linked Git repository, build/output settings) | the repository whose pushes deploy: a pipeline surface (`references/github-actions.md`, `references/scm-self-hosted-protection.md`) |
| Environment variables | `/v9/projects/<id>/env` — list keys, `type` (plain/encrypted/sensitive) and `target` (production/preview/development); values only where authorised | secrets exposed to **preview** deployments (reachable from any branch/PR), plain-text variables, `NEXT_PUBLIC_`-style prefixes that publish a value to the browser |
| Domains and DNS | `/v5/domains`, project domain list | dangling records and unverified domains (takeover), misconfigured SSL |
| Deployment protection | project settings: preview-deployment authentication, password protection, "Git Fork Protection" | whether a fork PR can build with secrets, whether previews are public |

Continue: a build-time secret published in a front-end bundle → `web-recon` / `web-methodology` for the exposed front end; the Git linkage → the SCM references of this skill.

## Evidence and completion

Per platform: the checks run with their answers, the credential's provenance (where it was found) and scope, the data classes reached, and the continuation owner. "Not tested: no credential/instance provided" is a valid line; a guessed result is not.

## Next steps

- Identity-provider findings that reach cloud accounts → `references/cloud-oidc-trust.md` for CI trust, `skill_ref('cloud-aws-methodology', 'federation')` / `skill_ref('cloud-azure-methodology', 'hybrid-tokens-exchange-arc')` for the federation side.
- Pipeline-shaped weaknesses (deploy on push, secrets in build env) → `references/github-actions.md`, `references/circleci-teamcity-travisci.md`, `references/concourse-buildkite-drone-airflow.md`, `references/scm-self-hosted-protection.md`.
- Hosted web front ends found through these services → `web-methodology` (`skill_load('web-methodology')`).
