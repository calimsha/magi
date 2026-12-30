# Cloud Azure Entra ID — Read-Only Enumeration

What a principal may do in the directory and on Azure resources, from read calls alone: users, groups, service
principals and apps, both role systems, devices and administrative units. Writes, tokens and public-client abuse are
`references/entraid-enumeration-tokens.md`; escalation is `references/entraid-privesc.md`. Scope/ROE and severity
caveats: see `cloud-azure-methodology`. Sign in only with the credential the row holds by its gate (`cred-use`).

## Entra ID Enumeration

### Connecting

```bash
az login                                  # opens browser; add --use-device-code if headless
az login -u <user> -p <password>
az login --identity                       # current host's managed identity
az login --service-principal -u <appId> -p <secret|~/cert.pem> --tenant <tenant>

az account get-access-token                                  # ARM token
az account get-access-token --resource-type ms-graph          # arm, batch, data-lake, media, ms-graph, oss-rdbms — the legacy `aad-graph` resource (graph.windows.net) is dead: Azure AD Graph was fully retired (general shutdown completed 2025-07-01)
az ad signed-in-user show
az account tenant list
```

```powershell
Connect-MgGraph -Scopes "User.Read.All","Group.Read.All","Directory.Read.All"
Connect-AzAccount
# The standalone AzureAD/MSOnline PowerShell modules are retired (stopped working from
# mid-October 2025) — use Microsoft Graph PowerShell (Connect-MgGraph / Get-Mg*) or
# Microsoft Entra PowerShell (Connect-Entra; Enable-EntraAzureADAlias aliases most legacy
# AzureAD cmdlets): https://learn.microsoft.com/en-us/powershell/microsoftgraph/migration-steps
# https://techcommunity.microsoft.com/blog/microsoft-entra-blog/important-update-azuread-powershell-retirement/4364989
# Token-based login (no interactive prompt) using an existing ARM/Graph token
Connect-AzAccount -AccountId <upn> -AccessToken $ManagementToken -MicrosoftGraphAccessToken $MsGraphToken
```

CLI/PowerShell logins authenticate through a Microsoft first-party public
client (`az` uses `04b07795-8ddb-461a-bbee-02f9e1bf7b46`, PowerShell uses
`1950a258-227b-4e31-a9cf-717495945fc2`) even though these client IDs don't
appear in the tenant's own application list — they're allowed by default
unless an admin explicitly blocks them.

### Users

```bash
az ad user list --output table
az ad user list --query "[?contains(displayName,'admin')].displayName"
az ad user show --id "user@corp.onmicrosoft.com"
az ad user get-member-groups --id <email>
# Cloud-native vs on-prem-synced split (onPremisesSecurityIdentifier null == cloud-only)
az ad user list --query "[?onPremisesSecurityIdentifier==null].displayName"
az ad user list --query "[?onPremisesSecurityIdentifier!=null].displayName"
# Azure RBAC roles held by a user (NOT Entra ID directory roles)
az role assignment list --include-inherited --include-groups --include-classic-administrators true --assignee <email>
```

```powershell
Get-MgUser -All
Get-MgUserMemberOf -UserId <UserId>
Get-MgUserAppRoleAssignment -UserId <UserId>          # Application roles, NOT Entra directory roles
Get-MgUser -All | Where-Object DisplayName -match 'admin'     # Graph has no contains() on displayName; filter client-side (or $search="displayName:admin" with ConsistencyLevel eventual)
Get-MgUserOwnedDevice -UserId <user-id>                    # devices the user owns (see Devices section)
```

### Groups

```bash
az ad group list --query "[].[displayName]" -o table
az ad group member list --group <group> --query "[].userPrincipalName" -o table
az ad group member check --group "VM Admins" --member-id <id>
az role assignment list --include-groups --include-classic-administrators true --assignee <group-id>
```

```powershell
Get-MgGroup -Filter "groupTypes/any(c:c eq 'DynamicMembership')" -Property DisplayName,MembershipRule
```

### Service Principals & Applications

App registration produces three distinct permission surfaces, enumerated
separately: permissions the **service principal** holds via
role assignment, permissions the **app** exercises on behalf of the
signed-in user, and **API permissions** (App-only/`Application`-type
Graph grants) that need no user context and no Entra ID role.

```bash
az ad sp list --all --query "[].[displayName,appId]" -o table
az ad sp show --id 00000000-0000-0000-0000-000000000000
az ad sp owner list --id <id> --query "[].[displayName]" -o table
az ad sp list --query '[?length(keyCredentials)>`0` || length(passwordCredentials)>`0`].[displayName,appId]' -o json

az ad app list --query "[].[displayName,appId]" -o table
az ad app owner list --id <id> --query "[].[displayName]" -o table
az ad app show --id "<app-id>" --query "requiredResourceAccess"   # API permissions -> resourceAppId + Scope/Role ids
az ad sp show --id <ResourceAppId> --query "oauth2PermissionScopes[?id=='<id>'].value" -o tsv   # resolve Scope
az ad sp show --id <ResourceAppId> --query "appRoles[?id=='<id>'].value" -o tsv                 # resolve Role

az identity list --output table   # managed identities -> continue enumeration in service principals
```

Enumerate Global Administrator, Application Administrator, and Cloud Application
Administrator directory-role members directly
(their role template GUIDs are stable across tenants:
`62e90394-69f5-4237-9190-012177145e10`,
`9b895d92-2cd3-47e6-9d34-754da64d2e48`,
`158c047a-c907-458f-9eaf-2490a15a3913`):

```bash
az rest --method GET --url "https://graph.microsoft.com/v1.0/directoryRoles/<role-template-id>/members"
```

**Application roles are not directory roles.** Enumerate directory assignments
through `GET /roleManagement/directory/roleAssignments` (filter by principal ID),
not `Get-MgUserAppRoleAssignment`.

### Azure RBAC vs Entra ID roles

Azure RBAC (`az role ...` / `Microsoft.Authorization`) governs Azure
*resources*; Entra ID directory roles (`directoryRoles` in Graph) govern
the *directory* itself. A principal's Azure role assignments and Entra ID
role assignments are enumerated completely differently and don't imply
each other:

```bash
az role definition list --custom-role-only
az role assignment list --all --query "[].roleDefinitionName"
az rest --method GET --uri "https://management.azure.com/{scope}/providers/Microsoft.Authorization/denyAssignments?api-version=2022-04-01"

# Entra ID (directory) roles
az rest --method GET --uri "https://graph.microsoft.com/v1.0/directoryRoles"
az rest --method GET --uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions" | jq '.value[]|select(.isBuiltIn==false)'
az rest --method GET --uri "https://graph.microsoft.com/v1.0/users/<user-id>/memberOf/microsoft.graph.directoryRole"
```

### Devices & Administrative Units

```powershell
Get-MgDevice -All
az rest --method GET --url "https://graph.microsoft.com/v1.0/devices/<device-id>/registeredOwners"
```
```bash
az rest --method GET --uri "https://graph.microsoft.com/v1.0/directory/administrativeUnits"
az rest --method GET --uri "https://graph.microsoft.com/v1.0/directory/administrativeUnits/<id>/scopedRoleMembers"
```
If a device (VM) is **Entra-joined**, an Entra ID user *may* be able to log
in — login still requires the VM's RBAC role assignments (Virtual Machine
User/Login or Administrator/Login) to permit that user. Only the user
registered as the device **owner** is guaranteed local admin.
