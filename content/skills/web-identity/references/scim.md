# SCIM provisioning endpoints (WSTG-IDNT-03)

SCIM is the API an identity provider uses to create, change and disable accounts in the application. It writes to the same user store as sign-up and the admin UI, often through code of its own; the standard sets no authentication method, so each product adds one, commonly a long-lived bearer token.

**Signal:** provisioning or "directory sync" settings with a SCIM URL and token, an Entra or Okta connector, a `scim` host or path, `application/scim+json`.

**Where:** `/scim/v2/ServiceProviderConfig`, `/Users`, `/Users/{id}`, `/Groups`, `/Bulk`; `filter=userName eq "x"`, `startIndex`, `count`.

Work in a tenant and with accounts of your own. Creating a user or changing one is `state-change` (`rules/core.md` §2): register each object with `record_fixture` first. Keep `Bulk` to your own objects.

## Who may call it

**Assumption:** only the identity provider holds a way in.

**Test:** `GET /scim/v2/Users?count=1` with no credential, with an ordinary user's session or API token, and with your second tenant's SCIM token against the first tenant's URL and user IDs. Read the connector settings as a lower-privileged admin and in the responses behind the page: is the token shown again?

**Proof:** a user record returned to a caller that is not this tenant's provider, or the token read by a role that may not provision. Control: the provider's own call succeeds.

**Not it:** `ServiceProviderConfig` alone answering; mTLS or a source allowlist that refuses you.

## It writes what the product refuses

**Assumption:** users made or changed over SCIM obey the same domain, role and attribute rules, and only mapped attributes are writable.

**Test:** `POST /Users` with `userName`, `emails`, `password`, `userType`, `groups` set to what sign-up or the UI would refuse (a domain the tenant has not verified, using a mailbox you control; a privileged role). On your own test user, send `PUT` and then `PATCH` for an unmapped or custom attribute, in several operation shapes:
```json
{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
 "Operations":[{"op":"replace","path":"userType","value":"admin"}]}
```
also without `path` (the attribute inside `value`), with the full `urn:...` attribute name, and as a `/Groups/{id}` membership add.

**Proof:** the account logs in with the chosen password, address or role, read back in the product.

**Not it:** a `200` that echoes the attribute while the product ignores it.

## Disabled on one path only

**Assumption:** `active:false` removes access. The flag may be read by the SSO path alone, or written to a field that other login code never looks at.

**Where:** every way the user can hold or regain access: live session, refresh token, API key, password login, password reset, magic link, SSO.

**Test:** give your test user a session, a refresh token and an API key, note one read each succeeds on, set `active` to `false` over SCIM, then repeat the reads and try each way of signing in again. Repeat after `DELETE /Users/{id}`.

**Proof:** one of them still reads the account's data, or signs in again.

**Not it:** a short-lived access token that works until its stated expiry and cannot be refreshed. The de-provisioning checks in `references/provisioning.md` apply.

Siblings: just-in-time SSO provisioning, directory sync, invitations (`references/provisioning.md`).
