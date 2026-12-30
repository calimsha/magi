# Cloud Azure — Directory-Role & Azure RBAC Privilege Escalation

Enumeration → `references/entraid-enumeration.md`; Tokens → `references/entraid-enumeration-tokens.md`; Auth-Method Persistence, PIM & Org Structure → `references/entraid-persistence-pim.md`.

## RBAC & Authorization Privilege Escalation

Two separate systems chain into each other: **Entra ID directory
roles** (granular `microsoft.directory/*` actions) and **Azure RBAC**
(`Microsoft.Authorization/*` actions over management groups/subscriptions/
resource groups). Not every granular built-in-role permission is eligible
for use in a custom role — check before assuming a listed action is
assignable outside its built-in role.

### Entra ID directory-role privesc

**Privileged Role Administrator** — can both assign roles to principals
and expand what a role is allowed to do:
```bash
az rest --method GET --uri "https://graph.microsoft.com/v1.0/directoryRoles"
az rest --method POST --uri "https://graph.microsoft.com/v1.0/directoryRoles/<roleId>/members/\$ref" \
  --headers "Content-Type=application/json" \
  --body "{\"@odata.id\": \"https://graph.microsoft.com/v1.0/directoryObjects/<userId>\"}"

# Expand a CUSTOM role's permission set
az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions/<role-id>" \
  --headers "Content-Type=application/json" \
  --body '{"rolePermissions":[{"allowedResourceActions":["microsoft.directory/applications/credentials/update"]}]}'
```

**Applications** (`microsoft.directory/applications*`):
- `.../credentials/update` — add a password/cert to an existing app;
  authenticate as it and inherit whatever API permissions it holds
  (`az ad app credential reset --id <appId> --append`).
- `.myOrganization/allProperties/update` — updates every writable property
  (including credentials) of any **single-tenant** app; commonly granted
  in custom "manage our apps" roles without the admin realizing the
  `.myOrganization` subtype still covers privileged apps. Confirm target
  is single-tenant (`signInAudience == AzureADMyOrg`) then
  `POST .../applications(appId='<id>')/addPassword`.
- `.../owners/update` — add yourself as owner, then reset credentials.
- `.../allProperties/update` — add an attacker redirect URI to an app
  already used by real users; a crafted login link using the new URI
  steals tokens silently if the user is already signed in.
- **Applications Privilege Escalation pattern**: default/custom apps with
  `Application`-type API permissions (no user context, no role needed) —
  add a credential to one and inherit its permissions wholesale (first-party
  apps are patched against this; custom high-privilege apps are a
  finding class).

**Service Principals** (`microsoft.directory/servicePrincipals*`):
- `.../credentials/update` — same pattern as applications; new SP
  passwords don't show in the web console (enumerate via
  `az ad sp list --query '[?length(keyCredentials)>\`0\`||length(passwordCredentials)>\`0\`]'`).
  A locked SP (`CannotUpdateLockedServicePrincipalProperty`) needs
  `applications/allProperties/update` first to clear
  `servicePrincipalLockConfiguration`.
- **Entra Agent ID blueprint credential abuse** (`AgentIdentityBlueprint.AddRemoveCreds.All`)
  — agent identity blueprints are application objects; adding a password
  to a blueprint lets you authenticate as the blueprint principal, set
  `fmi_path` to a target child agent identity, and exchange the resulting
  token as a `client_assertion` for a Graph token scoped to that agent —
  crossing dev/prod agent trust boundaries:
  ```bash
  az rest --method POST --url "https://graph.microsoft.com/beta/applications/<blueprint-object-id>/addPassword" \
    --headers 'Content-Type=application/json' --body '{"passwordCredential":{"displayName":"backdoor"}}'
  curl -X POST "https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token" \
    --data-urlencode "client_id=<blueprint-app-id>" --data-urlencode "client_secret=<new-secret>" \
    --data-urlencode "fmi_path=<target-agent-app-id>" --data-urlencode "grant_type=client_credentials" \
    --data-urlencode "scope=api://AzureADTokenExchange/.default"
  ```
  Hunt via `AADServicePrincipalSignInLogs.ServicePrincipalCredentialKeyId`
  matched to the newly added key, and `MicrosoftGraphActivityLogs` entries
  ending `/applications/<id>/microsoft.graph.addPassword`.
- `.../owners/update` — same owner-hijack pattern as applications. Restore an
  assessment-added owner with Microsoft Graph
  `DELETE /servicePrincipals/{service-principal-id}/owners/{owner-id}/$ref`.
  Keep the `/$ref` suffix: remove the ownership relationship, not the directory object.
  Use the appropriate Graph permission (application `Application.ReadWrite.OwnedBy`
  for an owned service principal, or another supported grant; delegated access also
  requires a supported Entra role). Record the change with `record_cleanup`, read
  back the owners and compare with the baseline, and mark resolved only after
  verifying restoration.
- `.../disable` / `.../enable` — flip an SP's enabled state as a step
  toward taking over one you can already reach.
- `getPasswordSingleSignOnCredentials` / `managePasswordSingleSignOnCredentials`
  — create/read SSO credentials used against third-party apps.

**Groups** (`microsoft.directory/groups*`, excludes role-assignable groups
for `allProperties`/`owners`/`members` update):
- `.../allProperties/update`, `.../owners/update`, `.../members/update` —
  add yourself to a privileged group, or become an owner and then add
  yourself.
- `.../dynamicMembershipRule/update` — rewrite a dynamic group's rule to
  match an attribute you already control (see `references/ca-device-bypass.md` § Dynamic Groups Abuse).

**Users**:
- `.../password/update` — reset any non-admin user's password (cannot be
  granted via custom role):
  ```bash
  az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/users/<user-id>" \
    --body '{"passwordProfile":{"forceChangePasswordNextSignIn":false,"password":"NewPass.234"}}'
  ```
- `.../basic/update` — modify arbitrary user properties (department,
  manager, etc.) — the standard lever for **qualifying yourself into a
  dynamic group** whose rule keys off one of those properties.

**Devices**:
- `.../registeredOwners/update`, `.../registeredUsers/update` — attach
  yourself to a device to inherit device-scoped access or Conditional
  Access "compliant device" trust.
- `deviceLocalCredentials/password/read` — read the backed-up local admin
  password for Entra-joined devices (LAPS-for-Entra equivalent):
  ```bash
  az rest --method GET --uri "https://graph.microsoft.com/v1.0/directory/deviceLocalCredentials"
  az rest --method GET --uri "https://graph.microsoft.com/v1.0/directory/deviceLocalCredentials/<id>?\$select=credentials"
  ```

**BitLocker**: `bitlockerKeys/key/read` — read recovery keys and decrypt
drives:
```bash
az rest --method GET --uri "https://graph.microsoft.com/v1.0/informationProtection/bitlocker/recoveryKeys"
```

### Azure RBAC / `Microsoft.Authorization` privesc

Dangerous when granted at **management group or subscription** scope —
permissions there are inherited by every child resource.

**Judge an assignment by its actions, not its name.**
**Assumption:** only Owner, Contributor and User Access Administrator matter; a logging or
backup role cannot run code.
**Signal:** any built-in role at subscription or resource-group scope.
**Where:** Log Analytics Contributor, for one, holds `Microsoft.Compute/virtualMachines/extensions/*`
(code on VMs) and `Microsoft.Storage/storageAccounts/listKeys/action`. Look too for
`runCommand/action`, `userAssignedIdentities/*/assign/action`, `federatedIdentityCredentials/write` and
`roleAssignments/write`.
**Test** (read-only):

```bash
az role assignment list --assignee <id> --all --query "[].[roleDefinitionName,scope]" -o tsv
az role definition list --name "<role>" --query "[].permissions[]"
# every role holding one action:
az rest --method GET --url "https://management.azure.com/subscriptions/<sub>/providers/Microsoft.Authorization/roleDefinitions?\$filter=hasAllPermissions('Microsoft.Storage/storageAccounts/listkeys/action')&api-version=2023-07-01-preview"
```

**Proof:** the action, read from the definition, over a scope holding a target resource; using it is a
separate gated step.
**Not it:** a wildcard cut back by `notActions`, or a deny assignment.
**Siblings:** plain Reader reads ARM deployment templates and extension settings whose secrets were not
passed as `SecureString`.

**`roleAssignments/write`** — grant any built-in/custom role (Owner,
Contributor, ...) to any principal object ID you know, over any scope you
hold this on:
```bash
az role assignment create --role Owner --assignee <objectId> --scope "/subscriptions/<sub>/resourceGroups/<rg>"
```

**`roleDefinitions/write`** — modify a custom role **already assigned**
to the compromised principal (privilege inflation is immediate), or
create a new over-privileged role and chain it with
`roleAssignments/write`.

**`elevateAccess/action`** — Entra ID Global-Administrator-only action
that grants Owner-at-root over every subscription in the tenant:
```bash
az rest --method POST --uri "https://management.azure.com/providers/Microsoft.Authorization/elevateAccess?api-version=2016-07-01"
az role assignment create --assignee "<objectId>" --role "Owner" --scope "/"
```

**`Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write`**
— add a Federated Identity Credential (FIC) to a user-assigned managed
identity, trusting an external OIDC issuer (e.g. GitHub Actions), then
mint Azure tokens as that identity from the external workload — a
persistence/identity-hijack primitive if the MI already has useful role
assignments. The issuer need not be a CI provider: any host you control serving
`.well-known/openid-configuration` and a JWKS works, for app registrations too
(`roadtx federatedappauth`, with the keys and discovery document made by `roadoidc` from the ROADtools
repository, which the pod does not carry):
```bash
az identity federated-credential create --name gh-fic --identity-name <mi-name> --resource-group <rg> \
  --issuer "https://token.actions.githubusercontent.com" \
  --subject "repo:<org>/<repo>:ref:refs/heads/main" --audiences "api://AzureADTokenExchange"
```

**`policyAssignments/write|delete`** / **`policyDefinitions/write`** —
disable or neuter Azure Policy guardrails blocking otherwise-restricted
operations:
```bash
az policy assignment update --name <name> --scope <scope> --enforcement-mode Disabled
az policy definition update --name <name> --rules @permissive-rules.json
```

**`Microsoft.Management/managementGroups/write`** and
**`.../subscriptions/write`** — create an unrestricted management group
and move a subscription into it, evading policies enforced higher in the
hierarchy.

## A B2B guest who can create a subscription here

**Assumption:** a guest with no directory or Azure role in the tenant can create nothing in it. Billing roles sit outside the directory.
**Signal:** any guest account in the tenant.
**Where:** the guest's **home** tenant holds the role: EA Account Owner or Enterprise Administrator; MCA billing account, billing profile or invoice section owner or contributor; Azure subscription creator. A free trial account has it.
**Test:** read the tenant's policy; any user can:

```bash
az rest --method GET --url "https://management.azure.com/providers/Microsoft.Subscription/policies/default?api-version=2021-10-01"   # blockSubscriptionsIntoTenant, exemptedPrincipals
```

`false`: the path is open. `true`, the default: closed on paper, exempted users aside; attempt it all the same.

The attempt leaves a billable subscription in the client's directory: written approval only, from your own test tenant invited as guest, cancelled afterwards. Two routes: create it (portal, home directory: Subscriptions, Add, Advanced, target directory), or transfer in one the guest already owns. A request the named owner must accept is not yet the proof.
**Proof:** an account with no role before is Owner of a subscription under the tenant's root management group, and `az role assignment list --scope /subscriptions/<id> --include-inherited` names the root-group admins above it.
**Not it:** a sanctioned guest subscription.
**Siblings:** what the Owner does next: a user-assigned identity (a service principal in the inviting directory) with a federated credential; the subscription's Azure Policy, edited or removed; a VM joined to Entra ID whose device falls into dynamic groups that Conditional Access trusts.

## A subscription moved out of the tenant

**Assumption:** a subscription stays under the directory that owns it.
**Signal:** a user, a guest above all, assigned Owner on a subscription directly (no condition, group or PIM).
**Where:** the subscription policy read above (`blockSubscriptionsLeavingTenant`, `exemptedPrincipals`) and `az role assignment list --role Owner --scope "/subscriptions/<id>"`.
**Test:** read only. Leaving is blocked by default since 1 May 2026 where the tenant never set the policy; an exempted user bypasses it, and the list shows to a Global Administrator. Never move a client's subscription: its role assignments and custom roles are deleted for good. Show the move between tenants of your own.
**Proof:** leaving allowed, or the user exempted, and an outsider holding that direct Owner; the user also has to exist in the target directory. Test whether the move also asks for the billing account's owner.
**Not it:** CSP, Microsoft Internal and Azure for Students Starter subscriptions cannot change directory. An Azure Policy deny does not show the move is closed: read the subscription policy.
