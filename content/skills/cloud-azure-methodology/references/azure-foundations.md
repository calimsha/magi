# Cloud Azure Foundations — Baselines, Hierarchy & Severity Framing

Load when scoping a white-box read baseline, reading a role assignment/custom role, or scoring a finding (`cloud-azure-methodology`).

## Read-only baseline & graph tooling

- **Read-only baseline for white-box review.** Entra ID tenant → **Global Reader**; Azure
  subscriptions → **Reader** on each in-scope subscription (`*/read` everywhere under it). Next
  best narrower option: **Security Reader** (`Microsoft.Authorization/*/read`,
  `Microsoft.Resources/*/read`, `Microsoft.Security/*/read`,
  `Microsoft.Management/managementGroups/read`, a few others) — expect to request more read
  roles mid-engagement. No single managed policy spans both systems (unlike AWS `ReadOnlyAccess`)
  — request and confirm the two baselines separately.
- **Let tooling build the graph.** `AzureHound` pulls directory roles + Azure RBAC + groups +
  resource inventory into BloodHound; `ROADrecon` covers the Entra directory side in depth;
  Prowler/ScoutSuite/Steampipe `azure`/`azuread` run read-only posture checks across both. All
  read-only recon — reach for the escalation catalogs in `references/entraid-privesc.md` only once the
  graph shows a path.

## Tenant, Management Group, Subscription & Resource Group Basics

Attacks → `references/entraid-privesc.md`.

- **Hierarchy, top to bottom**: root management group (one per tenant, immovable, contains
  everything) → management groups (optional, ≤6 levels, ≤10,000/directory, one parent each) →
  subscriptions (billing/resource boundary; trusts one Entra tenant; parent is a management
  group) → resource groups (lifecycle container; deleting it deletes everything inside) →
  resources. Every resource is in exactly one RG.
- **Permissions and policy inherit downward** — a role assignment or Azure Policy at a
  management group/subscription applies to everything beneath; always walk scope upward.
- **ARM resource ID**: `/subscriptions/{subId}/resourceGroups/{rg}/providers/{namespace}/{type}/{name}`.
- **Azure vs. Entra ID vs. Entra Domain Services** — three distinct products: Azure = resource
  platform; Entra ID = identity/access layer; Entra Domain Services = separate managed-domain
  product exposing legacy LDAP/Kerberos/NTLM, distinct from the Connect/Cloud Sync bridge in
  `references/hybrid-sync-auth-paths.md`.
- **Custom roles** — JSON with `actions` (management-plane), `dataActions` (data-plane),
  `notActions`/`notDataActions` (exclusions that do **not** deny — a permission excluded here
  still applies if another role grants it), `assignableScopes`. Wildcards allowed in custom
  roles, not in Entra ID roles.
- **RBAC vs. ABAC.** ABAC adds optional **role-assignment conditions** (currently blob + queue
  data actions only) filtering a grant by resource attributes; can only narrow, never deny.
- **Azure Policy** is a separate compliance/guardrail layer, not an access grant — but check for
  a `Deny`-effect policy at/above a resource's scope when an RBAC-permitted technique gets blocked.

## Azure-Specific Severity Framing

- **A demonstrated privesc chain to a Global-Administrator-equivalent Entra ID role, or to a
  Subscription-Owner-equivalent (or root-management-group-scoped) Azure RBAC role, is Critical
  regardless of chain length** — but the two are **different findings with different blast
  radii**; score and report separately:
  - **Global Administrator-equivalent (Entra ID)** — tenant-wide identity control (every
    user/group/app/device and, via the elevation path, potentially every subscription). The
    wider blast radius: one hop from directory to Azure RBAC across the whole tenant.
  - **Subscription Owner-equivalent (Azure RBAC)** — full control of that subscription (and,
    at a management group, everything beneath) but scoped to Azure resources; not a path back
    into the directory unless a specific escalation (e.g.
    `Microsoft.Authorization/roleAssignments/write` self-assignment, or a resource whose managed
    identity holds Entra privilege) is separately demonstrated.
- **Reachability drives severity, not the raw grant.** An over-permissioned role nothing can
  reach (no valid principal, unactivated PIM-eligible with no credible activation path, every
  route blocked) is a real finding but not Critical — reserve Critical for a demonstrated (or
  sign-off-gated-last-hop) chain.
