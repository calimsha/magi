# Cloud Azure — Auth-Method Persistence, PIM & Org Structure

Enumeration → `references/entraid-enumeration.md`; Tokens → `references/entraid-enumeration-tokens.md`; Directory-Role & Azure RBAC Privilege Escalation → `references/entraid-privesc.md`.

## Persistence via authentication methods (TAP, FIDO2, phone)

Adding an authentication method to an account **survives password resets and
MFA re-registration**. Manage
methods through Microsoft Graph only (`graph.microsoft.com`; the legacy Azure AD Graph
endpoint `graph.windows.net` no longer serves requests):

```bash
# List a user's authentication methods (UserAuthenticationMethod.Read.All / .ReadWrite.All;
# to manage other users' methods: Authentication Administrator / Global Admin role)
az rest --method GET --url "https://graph.microsoft.com/v1.0/users/<user-id>/authentication/methods"

# Temporary Access Pass — one-time or multi-use, configurable lifetime, satisfies MFA/CA
# requirements, and is NOT invalidated by a password reset:
az rest --method POST --url "https://graph.microsoft.com/v1.0/users/<user-id>/authentication/temporaryAccessPassMethods" \
  --headers "Content-Type=application/json" \
  --body '{"isUsableOnce": false, "lifetimeInMinutes": 480, "startsDateTime": "2026-12-03T00:00:00Z"}'
# https://learn.microsoft.com/en-us/graph/api/authentication-post-temporaryaccesspassmethods

# FIDO2 security key / phone method registration:
az rest --method POST --url "https://graph.microsoft.com/v1.0/users/<user-id>/authentication/fido2Methods" \
  --headers "Content-Type=application/json" --body '{...attestation...}'
az rest --method POST --url "https://graph.microsoft.com/v1.0/users/<user-id>/authentication/phoneMethods" \
  --headers "Content-Type=application/json" --body '{"phoneNumber": "+1...", "phoneType": "mobile"}'
# https://learn.microsoft.com/en-us/graph/authenticationmethods-get-started
```

**Enrollment controls that can block this:** Conditional Access registration policies and
authentication-strength policies (e.g. phishing-resistant-MFA-only registration, or
"require MFA to register security info") gate self-service addition of methods — read
`GET /identity/conditionalAccess/policies` (and authentication-strength policies) before
assuming a method can be added; unrestricted registration lets weak methods (SMS/voice)
in alongside strong ones (FIDO2/TAP).

Bounded validation: **test-owned accounts only**; record every method added and remove it
at close-out (`DELETE /users/<id>/authentication/<method-type>/<method-id>`). Detection:
Entra audit log "Add authentication method" / user-update events, sign-in logs showing TAP
usage, and MicrosoftGraphActivityLogs entries for the methods endpoints.

### A root CA added to certificate-based authentication

**Assumption:** certificate sign-in trusts only the organisation's own PKI, and turning it on
takes a directory administrator.
**Signal:** a service principal holding `Organization.ReadWrite.All`, or a principal you control holding
Authentication Policy Administrator or `Policy.ReadWrite.AuthenticationMethod` (PIM-eligible counts).
**Where:** the first adds a root CA to `certificateBasedAuthConfiguration`; the second enables the X.509
method and decides whether a certificate counts as MFA. A certificate from that root naming an
administrator's UPN then signs in as them, with no password.
**Test:** read only, unless approved:

```bash
az rest --method GET --url "https://graph.microsoft.com/v1.0/organization/<tenant-id>/certificateBasedAuthConfiguration"
az rest --method GET --url "https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/x509Certificate"
```

The write (`POST` the root to the first URL, `PATCH` the second to enabled) changes how the whole tenant
authenticates: written approval, both configurations saved first, a test user as the certificate's
subject, restored afterwards.
**Proof:** a sign-in as the test user with a certificate chaining to your root.
**Not it:** an enterprise or federated CA on record; compare thumbprint and issuer with the documented
PKI.
**Siblings:** the same escalation starts from any credential for an app that can grant itself that
permission (`references/entraid-enumeration-tokens.md`, app roles).

## PIM — eligible-role activation abuse

An **eligible** (PIM) assignment is not active privilege, but it is one activation away —
check it explicitly alongside active assignments:

```bash
# Eligible assignments for a principal (vs active roleAssignments)
az rest --method GET --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?\$filter=principalId eq '<object-id>'"
# Activation rules (approval? max duration? MFA/auth-context?) live in role-management policies, not roleDefinitions
az rest --method GET --url "https://graph.microsoft.com/v1.0/policies/roleManagementPolicyAssignments?\$filter=scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '<role-definition-id>'&\$expand=policy(\$expand=rules)"
# Azure-resource PIM (subscription/RG roles) lives under /roleManagement/azureResources/...
```

Activation (as the eligible principal) via a schedule request:

```bash
az rest --method POST --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleRequests" \
  --headers "Content-Type=application/json" \
  --body '{
    "action": "selfActivate",
    "principalId": "<object-id>",
    "roleDefinitionId": "<role-template-id>",
    "directoryScopeId": "/",
    "justification": "engagement ticket …",
    "scheduleInfo": {"startDateTime": "2026-12-03T00:00:00Z", "expiration": {"type": "afterDuration", "duration": "PT1H"}}
  }'
# https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-activate-role
# API overview: https://learn.microsoft.com/en-us/graph/api/resources/privilegedidentitymanagementv3-overview
```

Abuse angles to check on the read side: role settings with **no approval required** and no
activation MFA/strength (`approvalRequired: false`) make activation a single POST;
**approval gaps** — an approver list containing accounts you control; **PIM for Groups** —
eligible membership/ownership of a role-assignable group turns group activation into role
activation;
and **no-expiry activations** (`expiration.type: "noExpiration"`) — standing privilege.

Bounded validation: activate only on **test-owned principals/roles**, with justification
recorded, a time-boxed duration, and `selfDeactivate` afterwards; approval-required roles
stay pending unless an authorized approver acts — never social-engineer approvers.

## Account & Org Structure (Management Groups, Subscriptions, Resource Groups)

Management-group/subscription/RG enumeration (inheritance rules:
`cloud-azure-methodology`):

```bash
az account management-group list
az account management-group show --name <name> --expand --recurse
az account list --output table
az group list --subscription "<subscription>" --output table
```

## Next steps

- PRT theft/forging → `references/endpoint-tokens-prt.md`; Connect/Cloud Sync extraction, seamless SSO, PTA, ADFS, cloud-Kerberos-trust → `references/hybrid-sync-auth-paths.md`, `references/hybrid-tokens-exchange-arc.md`
- On-prem AD trust-abuse + lateral movement once a hybrid finding lands you there → `ad-methodology` `skill_ref('ad-methodology', 'trusts')`, `skill_ref('ad-methodology', 'relay-lateral-movement')`
- What a compromised identity/SP/App-Proxy app reaches → `references/compute-vms.md`, `references/apps.md`
- Storage/data-plane handoff → `references/storage-blob.md`
- Sign-in logs / Identity Protection / Sentinel coverage + evasion → `references/security-monitoring-sentinel.md`
- Cloud Azure Conditional Access, MFA Bypass, Dynamic Groups & Device/Intune → `references/ca-device-bypass.md`
- M365 workload post-exploitation (Exchange Online mail, SharePoint/OneDrive, Teams, Purview eDiscovery) → `references/m365.md`
- Cloud Azure Initial Access — Phishing & Password Spraying → `references/initial-access.md`
