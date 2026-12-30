
# Cloud GCP IAM & Identity — Primer and Read-Only Enumeration

Who the identity is and what it may do, from read calls alone. Companion references: `references/iam-privesc-orgpolicy.md`.

**Operator-provisioned tools:** check `command -v gcloud`. These commands are absent from the Exegol
FULL image; if missing in the assigned pod, hand back the exact prerequisite. Workers never install
tools (core.md §5).

Scope/ROE and severity caveats: see `cloud-gcp-methodology`. File-specific: many
techniques are irreversible/noisy (creating SA keys, rewriting IAM at project/
folder/org scope, disabling Org Policy guardrails, destroying KMS/Secret versions,
DWD impersonation) — note exact rollback. Cloud Audit Logs record Admin Activity
by default and can't be disabled for most services — assume everything mutating is
attributable; read-only enum and `testIamPermissions` first.

## Scope

- **Enumeration / permission-testing** — service-account/role/policy listing (`gcloud iam`, `resourcemanager`), Cloud Asset Inventory bulk analysis (`searchAllIamPolicies`/`analyzeIamPolicy`/`searchAllResources`), `testIamPermissions` + CloudPEASS/GCPPEAS probing, service-account existence (`serviceAccounts.get`), Workspace-domain fingerprinting (DNS TXT/SPF/signup/recovery).
- **IAM privesc catalog** — SA impersonation (`serviceAccountKeys.create`/`getAccessToken`/`signBlob`/`signJwt`/`implicitDelegation`/`getOpenIdToken`/`setIamPolicy`), `iam.serviceAccounts.actAs`+launch confused-deputy across Compute/Functions/Run/Build/Deployment Manager (GCP's PassRole analog), custom-role self-escalation (`iam.roles.update`/`create`), hierarchy `setIamPolicy` rewrites (orgs/folders/projects).
- **Guardrail / default-access** — Org Policy disabling (`orgpolicy.policy.set` on boolean constraints), Resource Manager default Project/Billing Creator + auto-Owner-on-create + project migration. IAM Conditions, tags, deny policies, Principal Access Boundaries and VPC Service Controls → `references/iam-guardrails.md`.

## GCP Identity Primer

- **Resource hierarchy**: `Organization → Folders → Projects → Resources`.
  IAM bindings and Org Policy constraints set higher in the hierarchy are
  inherited by everything below. There is **no centralized list of a
  principal's permissions** — policies are attached per-resource; use Cloud
  Asset Inventory (below) or per-resource reads.
- **Role types**: primitive (`Owner`/`Editor`/`Viewer`, pre-IAM), predefined
  (Google-managed, per-service), and custom (attacker-definable permission
  sets — see `iam.roles.create`/`iam.roles.update` in `references/iam-privesc-orgpolicy.md` § Custom-role self-escalation).
- **Service accounts** are the SA/IAM-role equivalent. Any SA can be attached
  to any resource without a trust-policy-style reciprocal grant (unlike AWS
  role trust policies) — the only gate is `iam.serviceAccounts.actAs` on the
  caller. Two access paths exist: **OAuth tokens** (short-lived, scope-
  limited, e.g. from the metadata server) and **user-managed keys**
  (long-lived RSA key pairs — dangerous, Google recommends against creating
  them, and Org Policy can block their creation entirely).
- **Access scopes** additionally cap what an OAuth token issued to an
  instance/resource can do, independent of IAM — `cloud-platform` scope is
  the broad one, but it still doesn't bypass IAM checks.
- **Principal Access Boundary (PAB) policies** are GCP's analog to AWS IAM
  permissions boundaries — an org-level policy that further *restricts*
  which resources a principal set is eligible to reach, applied via a
  separate policy binding. It only takes away access, never grants it, and only
  for the permissions on its list (`references/iam-guardrails.md`).
- **Org Policy vs IAM** are separate control planes: IAM grants *who can do
  what*, Org Policy constrains *how resources may be configured* (e.g.
  disable SA key creation, require OS Login, block public IPs). See
  `orgpolicy.policy.set` in `references/iam-privesc-orgpolicy.md` § "Organization Policy Abuse" for abusing this.
- **Default access on org creation**: every user in the domain is
  automatically granted `Billing Account Creator` and `Project Creator` at
  the organization. A user who creates a project is **automatically granted
  Owner over it** — so any Workspace user, even with no explicit GCP grant,
  can spin up their own project and run arbitrary services (crypto-mining,
  Workspace enumeration, phishing infra) inside it.
- **Terraform IAM semantics** matter when you find `.tf`/`.tfstate` in a
  repo or bucket during recon: `google_project_iam_member` is
  non-authoritative for one role (additive), `google_project_iam_binding` is
  authoritative for one role (overwrites that role's members), and
  `google_project_iam_policy` is authoritative for the **entire project**
  — same tfstate-leaks-intended-IAM pattern as AWS.

## IAM & Org-Policy Enumeration

```bash
# Identity / service accounts
gcloud auth list
gcloud iam service-accounts list --project <project>

# Roles
gcloud iam roles list --project $PROJECT_ID       # custom roles only
gcloud iam roles describe roles/container.admin    # perms in a predefined role
gcloud iam roles describe --project <proj> <role>

# IAM policies at each hierarchy level
gcloud organizations get-iam-policy <org_id>
gcloud resource-manager folders get-iam-policy <folder-id>
gcloud projects get-iam-policy <project-id>

# What can I actually do / grant?
gcloud iam list-testable-permissions --filter "NOT apiDisabled: true" <resource>
gcloud iam list-grantable-roles <project URL>

# Org Policy
gcloud resource-manager org-policies list --organization=ORG_ID
gcloud resource-manager org-policies list --folder=FOLDER_ID
gcloud resource-manager org-policies list --project=PROJECT_ID
gcloud resource-manager org-policies describe <policy> [--folder|--organization|--project <id>] [--effective]
```

### Cloud Asset Inventory — bulk IAM analysis

The closest equivalent to AWS `get-account-authorization-details`; each
call needs its own Cloud Asset permission:

```bash
# cloudasset.assets.searchAllIamPolicies — every IAM policy in scope
gcloud asset search-all-iam-policies --scope organizations/123456
gcloud asset search-all-iam-policies --scope folders/1234567
gcloud asset search-all-iam-policies --scope projects/project-id-123123

# cloudasset.assets.analyzeIamPolicy — what can THIS identity reach?
gcloud asset analyze-iam-policy --organization=<org-id> --identity='user:email@target.com'

# cloudasset.assets.searchAllResources — inventory resources in scope
gcloud asset search-all-resources --scope organizations/123456
```

### `testIamPermissions` — stealth permission confirmation

`testIamPermissions` returns which of a supplied permission list the caller
actually holds, **without requiring any IAM permission to call it**. When
you can't read policies directly, brute-force the unknown set with
[CloudPEASS/GCPPEAS](https://github.com/peass-ng/CloudPEASS).

### Workspace user/group enumeration (from a project)

Where the Admin SDK and Cloud Identity APIs are already enabled and the identity
has Workspace-side permission, the Workspace directory reads from inside GCP
(enabling an API is a change: `references/identity-oauth.md`):

```bash
gcloud organizations list   # DIRECTORY_CUSTOMER_ID = Workspace customer ID
gcloud beta identity groups preview --customer <workspace-id>

gcloud identity groups memberships list --group-email=<email>
gcloud identity groups memberships search-transitive-memberships --group-email=<email>
gcloud identity groups memberships search-transitive-groups --member-email <email> \
  --labels=cloudidentity.googleapis.com/groups.discussion_forum
```

### Unauthenticated principal/org enumeration

**Is the domain on Workspace?** DNS TXT `google-site-verification=` and an
SPF entry `include:_spf.google.com` indicate it (verify); a signup
"already-in-use" response or the
account-recovery flow
against a guessed admin address are further leads.

**Service-account existence** — query the IAM REST resource directly against a **concrete** project ID
(the `projects/-` wildcard gives misleading status codes):

```bash
curl https://iam.googleapis.com/v1/projects/<project-id>/serviceAccounts/<sa-email>
# 403 PERMISSION_DENIED -> account likely exists (auth required)
# 404 NOT_FOUND         -> unknown account or wrong project
```

### Workload Identity Federation over-trust

If a compromised identity can read a CI workflow (commonly GitHub Actions)
referencing a GCP service account via Workload Identity Federation, check
the provider/member's `attribute-condition` and the binding's
`principalSet://` member string for a wildcard:

```bash
gcloud iam service-accounts get-iam-policy "${SA_EMAIL}"
```

`roles/iam.workloadIdentityUser` bound to `principalSet://iam.googleapis.com/${POOL_ID}/*` grants EVERY identity in the
pool (any repo, any org) impersonation. A correctly scoped member looks like
`principalSet://iam.googleapis.com/projects/<p>/locations/<l>/workloadIdentityPools/<pool>/attribute.repository/org/repo`
— missing repo/org scoping (or a wildcard) means anyone with a GitHub Actions
workflow in the trusted pool can mint tokens for the bound service account,
mirroring the AWS OIDC `sub`-wildcard misconfiguration pattern. Without a wildcard, check
who administers the pool's providers: `references/iam-privesc-orgpolicy.md`.
