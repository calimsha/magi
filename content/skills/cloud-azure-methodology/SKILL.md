---
name: cloud-azure-methodology
description: "Azure, Entra ID and M365: roles, Conditional Access, tokens and PRTs of a joined device, the Entra Connect bridge, Power Platform, VMs, storage, Key Vault. Covers read-before-you-act across Azure's two independent permission systems (Azure RBAC role-assignment enum + Entra ID directory roles via Graph, read-only baselines, deny-assignment precedence), tenant/management-group/subscription/resource-group hierarchy + Global-Admin→Azure-RBAC elevation, cost/blast-radius sign-off, the dual-permission-model reporting requirement, the on-prem hybrid-identity blast-radius note, severity framing, an identity-first testing order, and routing to per-service deep references — Entra ID enum/token/FOCI/CA-bypass + RBAC privesc, hybrid-identity (Connect Sync/PTA/PRT/Cloud-Kerberos on-prem bridge), VM/ACI/ACA compute, App/Function/Logic/Automation apps, Storage/SQL/CosmosDB data, and Key Vault/Sentinel/Defender monitoring. Use for ANY Azure engagement — scoping, deciding what to test after Entra/RBAC recon, judging sign-off, or reaching a specific Azure technique (this spine routes to the reference that covers it)."
cwe: [CWE-200, CWE-269, CWE-284, CWE-287, CWE-522, CWE-863]
---

# Cloud Azure Methodology — Routing Spine & Engagement Guidance

**Operator-provisioned tools:** check `command -v azurehound`. These commands are absent from the
Exegol FULL image; if missing in the assigned pod, hand back the exact prerequisite. Workers never
install tools (core.md §5).

**Operator-provisioned Python dependencies:** `msal` are absent from the default Exegol FULL
`python3`. Check the interpreter that will run the procedure with `python3 -c "import msal"` (or the
operator-supplied interpreter). If an import is missing, hand back the exact library and interpreter
prerequisite; workers never install it (core.md §5).

References return whole; load a data-service reference when a matching service surfaces, not with every identity check.
Potential blast radius is not scope: confirm explicit authorization before following
discovered tenants, subscriptions or accounts, and request applicable `scope` or
`new-host` gates for new destinations (`roles/handler.md` "Gates and new hosts").

## Reference Index

Full coverage per reference → `references/reference-index.md`.

Routing: Suggested Testing Order below. Signals that open a reference:

- A Conditional Access policy with an excluded resource, MFA or a compliant device in the way, a dynamic group,
  Application Proxy, Intune → `references/ca-device-bypass.md`
- No credential yet, or users who may sign in to the Azure CLI (code phishing, password spraying) →
  `references/initial-access.md`
- Vault, Event Grid or SQL server names in a script, a certificate or a log; a `database.windows.net` host that answers
  over HTTPS → `references/databases-files.md`
- A directory or Azure RBAC role held, guest accounts, a guest-created subscription, a user who can move one out
  of the tenant → `references/entraid-privesc.md`
- An app holding `Organization.ReadWrite.All`, a PIM-eligible role, rights over sign-in methods →
  `references/entraid-persistence-pim.md`
- Code execution or a user session on a joined endpoint, a stolen portal cookie, a device-code grant where users may
  register devices (PRT, Windows Hello keys, cached tokens) → `references/endpoint-tokens-prt.md`
- Mail, files or Teams within a token's reach; Power Platform environments, tenant isolation relied on beside the
  HTTP connector → `references/m365.md`
- A host under `azure-api.net`, with or without a subscription key → `references/platform-services.md`

**Arriving with a recovered credential** (SSRF'd managed-identity token, stolen
SP secret/cert): `references/compute-vms.md` for the instance-metadata origin, then
the Confirm-Access-Before-You-Act enumeration below — Azure's two permission
systems decide what the token reaches.

## General Approach: Confirm Access Before You Act

Every `cloud-azure-*` skill assumes a starting identity (user credential,
service-principal secret/cert, stolen managed-identity token). Establish **what it
can do** through Azure's two permission systems separately:

- **Azure RBAC (resource permissions) — enumerate role assignments at every scope.** A
  role granted at a management group or subscription is **inherited** by everything beneath;
  check all four scope levels:
  ```bash
  # Everything a principal has, at any scope, inheritance resolved
  az role assignment list --assignee <principal-id-or-upn> --all -o table

  # Explicit scope walk: management group -> subscription -> resource group -> resource
  az role assignment list --scope "/providers/Microsoft.Management/managementGroups/<mg-id>" -o table
  az role assignment list --scope "/subscriptions/<sub-id>" --include-inherited -o table
  az role assignment list --scope "/subscriptions/<sub-id>/resourceGroups/<rg>" --include-inherited -o table

  # What a given role name/ID actually grants (actions/dataActions/notActions)
  az role definition list --name "<role-name-or-id>" -o json
  ```
  **Deny assignments take precedence over role assignments.** **Azure RBAC is purely
  additive** — no role can explicitly deny (only a deny assignment or Azure Policy `deny`),
  so an over-broad role assignment is a finding the moment it's reachable.
- **Entra ID directory roles — a separate system, enumerate separately.** Entra ID roles
  (Global Administrator, Privileged Role Administrator, User Administrator, …) control the
  *directory* and are **independent from Azure RBAC** (each grants nothing over the other by
  default). The one bridge: **Global Administrator can elevate to User Access Administrator at
  the root management group** (Entra admin center → Properties → "Access management for Azure
  resources"), cascading Azure RBAC downward — check this explicitly on any Global-Admin finding.
  Query via Graph, not `az role assignment list`:
  ```bash
  # Groups and directory roles the current/target principal is a transitive member of
  az rest --method GET --url "https://graph.microsoft.com/v1.0/me/memberOf"
  az rest --method GET --url "https://graph.microsoft.com/v1.0/users/<object-id>/memberOf"

  # Entra ID directory role assignments (active), scoped to a principal
  az rest --method GET --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?\$filter=principalId eq '<object-id>'"
  ```
  If PIM is in use, also check *eligible* assignments — an eligible-but-not-activated Global
  Admin is still a finding (activation friction, not absence of privilege). Activation
  mechanics (selfActivate schedule requests, approval gaps, PIM for Groups) → `references/entraid-persistence-pim.md`.
- **Read-only baseline, graph tooling, hierarchy/inheritance, custom roles, RBAC vs ABAC, Azure Policy** → `references/azure-foundations.md`; reach for the escalation catalogs in
  `references/entraid-privesc.md` only once the graph shows a path.

Map both systems before spending a mutating call and its Activity Log / sign-in-log record.

## Azure-Specific Engagement Guidance

Flag and get sign-off before running, even in scope:

- **Cost / resource-sprawl (same shape as AWS).** Launching VMs, VMSS, Container Instances, or
  AI Foundry/Azure OpenAI compute to *prove* a privesc bills immediately (worse on GPU/large
  SKUs). Spraying resource creation across RGs/regions to map a boundary is cheap individually
  but expensive/noisy in aggregate and can trip shared subscription quotas. Prove reachability
  via role reads where possible; reserve real proof for the smallest SKU, shortest lifetime,
  torn down immediately.
- **What deletes, overwrites or locks data** (a storage account deleted to take its name, a queue deleted or
  cleared) — a `destructive` gate (core.md §2). The role assignment and what still writes there are proof enough.
- **Dual-permission-model reporting requirement.** **A finding must name which system
  grants the escalation** — "reaches Global Administrator (Entra ID)" vs "reaches Owner on
  subscription X (Azure RBAC)", never "reaches admin".
- **On-prem AD hybrid-identity bridge.**
  If Entra Connect/Cloud Sync, PTA, Seamless SSO, or Cloud Kerberos Trust is present
  (`references/hybrid-sync-auth-paths.md`), a cloud finding can mean **on-prem AD compromise** — the
  sync account commonly holds DCSync rights. Confirm the on-prem domain is explicitly in scope
  before pulling this thread.

## Azure-Specific Severity Framing

Baseline tiers and marginal-capability caps: `skill_ref('web-methodology', 'severity')`. The Azure delta:

A demonstrated chain to a Global-Administrator-equivalent Entra ID role or a Subscription-Owner-equivalent
(or root-management-group-scoped) Azure RBAC role is Critical; score the two separately. Reachability drives
severity, not the raw grant. Full framing → `references/azure-foundations.md`.

## Suggested Testing Order

Start with identity, regardless of starting credential:

1. **`references/entraid-enumeration.md`** — always first. Enumerate Entra ID directory roles + Azure RBAC
   assignments, then check direct privesc, token/FOCI abuse (`references/entraid-enumeration-tokens.md`), CA gaps, auth-method persistence and
   PIM-eligible roles. A tenant with guests: read its subscription policy (`references/entraid-privesc.md`,
   "A B2B guest"). Mgmt-group/subscription/RG enum happens here too; the reachable
   roles/scopes/apps decide what to open next. **Directory roles that carry M365 workloads
   (Global/Exchange/eDiscovery Admin) → `references/m365.md` for mail, files, chat and
   Purview.**
2. **`references/hybrid-sync-auth-paths.md` / `references/hybrid-tokens-exchange-arc.md` if an on-prem AD bridge exists** (PRT and
   endpoint tokens: `references/endpoint-tokens-prt.md`) — the **highest-value
   pivot when present**: turns a cloud foothold into a potential on-prem DA path (or vice versa).
   Confirm scope first.
3. **Branch on recon**: VMs → `references/compute-vms.md`; ACI/ACA/ACR → `references/compute-containers.md`; App/Function/Logic Apps →
   `references/apps.md`; Automation Accounts → `references/automation-accounts.md`;
   APIM/SWA/AVD/AI Foundry/Front Door → `references/platform-services.md`;
   Storage/SQL/MySQL/PostgreSQL/CosmosDB/Queue/Service Bus/Event Grid/Files →
   `references/storage-blob.md` / `references/messaging-events.md` /
   `references/databases-files.md`.
4. **`references/security-keyvault.md` + `references/security-monitoring-sentinel.md` *before* anything noisy** — know Key Vault exposure and
   Monitor/Sentinel/Defender coverage (incl. the Graph-Activity-Log-vs-ARM visibility gap)
   before triggering it, not as a retrospective check.

**Gaps.** No dedicated AKS content (`references/compute-containers.md` →
`skill_ref('kubernetes-methodology', 'rbac-privesc')`). M365/SaaS post-exploitation lives in
`references/m365.md` (`skill_ref('cloud-azure-methodology', 'm365')`); Exchange Hybrid ACS stays in
`references/hybrid-tokens-exchange-arc.md`. Details → `references/reference-index.md`.

## Next steps

| What is seen | The lead's question | Open |
|---|---|---|
| A role or a permission that grants, assigns or consents (a directory role, `roleAssignments/write`, an app role) | which identity above this one does it give | `references/entraid-privesc.md` |
| A VM, an app or an Automation account | what identity runs it, and can this one change what it runs | `references/compute-vms.md`, `references/apps.md`, `references/automation-accounts.md` |
| A store or a vault this principal can read | what does it hold that the principal's task does not need | `references/storage-blob.md`, `references/security-keyvault.md` |
| A synchronisation with an on-premises directory | which side takes the other | `references/hybrid-sync-auth-paths.md` |

- A Mac enrolled in Intune, or one with an `extensiblesso` payload (Platform SSO) →
  `skill_ref('macos-methodology', 'launchd-mdm')`.
- The question is whether a user would give the sign-in away (device code allowed, a weaker method still offered,
  Teams open to outside tenants, helpdesk resets) → `skill_ref('phishing-methodology', 'identity-lures')`.
