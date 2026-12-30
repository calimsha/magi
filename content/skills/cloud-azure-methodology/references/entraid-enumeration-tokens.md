
# Cloud Azure Entra ID — Tokens, Public Clients, FOCI & Directory Abuse

Directory-Role & Azure RBAC Privilege Escalation → `references/entraid-privesc.md`; Auth-Method Persistence, PIM & Org Structure → `references/entraid-persistence-pim.md`.

**Operator-provisioned Python dependencies:** `msal` are absent from the default Exegol FULL
`python3`. Check the interpreter that will run the procedure with `python3 -c "import msal"` (or the
operator-supplied interpreter). If an import is missing, hand back the exact library and interpreter
prerequisite; workers never install it (core.md §5).

Scope/ROE and severity caveats: see `cloud-azure-methodology`. File-specific:
role assignments, app credentials, group
memberships, and CA changes are durable/disruptive if reverted incorrectly — note
rollback. Device-code and OAuth consent-grant phishing require interacting with a
real/simulated user and must be explicitly authorized as social engineering.
Password spraying is loud and lockout-risking — flag even in scope.

## Writes the enumeration opens

The reads that find them are `references/entraid-enumeration.md`. Each of these changes the tenant: it needs the
applicable approval and a cleanup record.

```powershell
New-MgGroupMember -GroupId <group_id> -DirectoryObjectId <user_id>   # owners can add members
# password reset on a target user: PATCH /users/<id> passwordProfile — see `references/entraid-privesc.md` § Entra ID directory-role privesc
```

An app with the Microsoft Graph **`AppRoleAssignment.ReadWrite.All`** application
permission can grant app roles; it does not directly assign Global Administrator.
The escalation chain is: grant its service principal Graph's
`RoleManagement.ReadWrite.Directory` application role, obtain a **new Graph access
token** carrying that permission, then create a directory-role assignment via
`POST /roleManagement/directory/roleAssignments` with the principal ID, role
definition ID and authorized directory scope. Each mutation requires the applicable
approval and cleanup record.

An application's **owner** can add a new credential and authenticate as
it; logins as a service principal never show as risky sign-ins and are
never subject to MFA.

## Tokens, Public Clients & FOCI

Entra ID implements OAuth 2.0 + OIDC. **Confidential clients** hold their
own credential (secret/cert) and can prove who they are; **public
clients** (Azure CLI, PowerShell, most first-party mobile/desktop apps)
have no secret, so **anyone can impersonate them when requesting
tokens**.

### ROPC / password grant

Direct credential validation against the token endpoint using a public
client ID — proves a password correct without a browser-based Conditional
Access flow:

```bash
curl -X POST "https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "client_id=f05ff7c9-f75a-4acd-a3b5-f4b6a870245d" \
  --data-urlencode "grant_type=password" \
  --data-urlencode "username=user@corp.com" \
  --data-urlencode "password=Password123!" \
  --data-urlencode "scope=https://graph.microsoft.com/.default"
```

### Token types and useful claims

- **Access token** — presented to the resource server; scoped to one
  user+client+resource combination; cannot be revoked before expiry
  (1h default).
- **ID token** — basic identity info, bound to user+client.
- **Refresh token** — used to mint new access/ID tokens; default 90-day
  expiry if inactive, effectively no expiry while actively used; can be
  revoked; getting a new refresh token does **not** revoke the old one.

Useful JWT claims: `appid` (client used), `appidacr` (0 = public client,
1 = secret used), `acr`/`amr` (auth strength/method — `pwd` = password
used), `oid`/`tid` (principal/tenant), `scp` (scopes), `groups`.
**Conditional Access context (like source IP) is baked into the token at
issuance** — a token minted from an allowed IP keeps working from a
disallowed IP afterward.

### FOCI — cross-client, cross-tenant refresh token privesc

Refresh tokens are bound to **user + client**
only — never to a resource or tenant. A **Family of Client IDs (FOCI)**
member app's refresh token can therefore mint access tokens for any
resource *and* be handed to any other FOCI client's `client_id` to mint
tokens as if the user had authenticated to that app directly, no secret
required (public clients). Start with the narrowest possible client/scope
(e.g. via device-code phishing, `references/initial-access.md` § Device Code Authentication Phishing) and pivot outward.

```python
import msal
client = msal.PublicClientApplication("<foci-client-id>")
new_tokens = client.acquire_token_by_refresh_token(refresh_token, scopes=["https://graph.microsoft.com/.default"])
# Same refresh token, DIFFERENT client_id and DIFFERENT resource scope both work:
other_client = msal.PublicClientApplication("d3590ed6-52b3-4102-aeff-aad2292ab01c")  # Microsoft Office
pivoted = other_client.acquire_token_by_refresh_token(new_tokens["refresh_token"], scopes=["https://outlook.office.com/.default"])
```
Known FOCI client IDs: [secureworks/family-of-client-ids-research](https://github.com/secureworks/family-of-client-ids-research/blob/main/known-foci-clients.csv).

### NAA / BroCI (Nested App Authentication / Broker Client Injection)

A refresh token minted inside a **brokered portal flow** (e.g. the Azure/
Entra portal itself) can be replayed with extra broker parameters
(`brk_client_id`, broker `redirect_uri`, `Origin` header) to pivot into
another trusted first-party app/resource pair — unlocking pre-consented
paths a plain FOCI exchange can't reach. A normal refresh token (e.g. from
device-code flow) usually fails this with `AADSTS900054`; you need one
already minted in a matching brokered context — capture it from browser
DevTools Network traffic while signed into `entra.microsoft.com` (filter
`oauth2/v2.0/token` and `management.core.windows.net`). Check
entrascopes.com for known BroCI trust
relationships.

### Sign-in log blind-spot classes

A live one is client-ID spoofing (`references/initial-access.md`): a
`client_id` that names no application fails after the password check, so
a correct password is logged as a failed sign-in with a blank application
name. Never assume a valid token
implies a matching sign-in log entry — correlate non-interactive sign-in
logs, Graph Activity Logs, and downstream resource activity by IP/OID/
time window instead.

### Where tokens live on disk

Az CLI, PowerShell, Windows broker and macOS Keychain caches → `references/endpoint-tokens-prt.md`.
