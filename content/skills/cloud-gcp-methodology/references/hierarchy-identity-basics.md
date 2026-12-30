
# Cloud GCP Resource Hierarchy, IAM & Identity Basics

Background for reading an IAM binding/policy/role correctly (attacks → `references/iam-privesc-orgpolicy.md`):

- **Hierarchy**: Organization → Folders → Projects → Resources, policy/permission
  inheriting downward — always walk scope upward. A project outside any org can be
  migrated in with `resourcemanager.projectCreator` + `resourcemanager.projectMover`;
  one already in a *different* org needs Google support to release it.
- **Three IAM role types**: basic/primitive (Owner/Editor/Viewer — legacy, broad),
  predefined (granular, per-service, Google-managed), custom (user-defined). Some
  predefined roles attach only to service accounts, never users.
- **Principal Access Boundary (PAB) policies** are GCP's closest analog to an AWS
  permissions boundary: an org-level policy that *restricts* which resources a
  principal set can reach, on top of IAM — grants nothing itself, and blocks only
  the permissions its enforcement version lists:
  ```bash
  gcloud iam principal-access-boundary-policies create PAB_POLICY_ID \
    --organization=ORG_ID --location=global \
    --details-rules=pab-rules.json --details-enforcement-version=latest

  gcloud iam policy-bindings create BINDING_ID \
    --project=PROJECT_ID --location=global \
    --policy="organizations/ORG_ID/locations/global/principalAccessBoundaryPolicies/PAB_POLICY_ID" \
    --target-principal-set='//cloudresourcemanager.googleapis.com/projects/TARGET_PROJECT_ID'
  ```
  A PAB narrowing a principal set is a real reason an IAM-reachable-looking chain
  might not be live — check for one, and for its gaps (`references/iam-guardrails.md`).
- **Organization Policy constraints** are guardrails at org/folder/project (disable
  SA key creation, restrict public GCS, require OS Login), inherited like IAM.
  Disabling them (`orgpolicy.policy.set`) is covered as abuse in `references/iam-privesc-orgpolicy.md`.
- **No native Users/Groups in the GCP Console** — user/group management is
  Workspace/Cloud Identity (`admin.google.com`). Recon targets by name: `gcp-organization-admins` (highest-value),
  `gcp-security-admins`, `gcp-billing-admins`, `gcp-network-admins`. Groups-carrying-IAM
  privesc → `references/workspace-pivoting-persistence.md`.
- **Service accounts**: auto-generated follow predictable naming
  (`PROJECT_NUMBER-compute@developer.gserviceaccount.com`,
  `PROJECT_ID@appspot.gserviceaccount.com`); custom follow
  `NAME@PROJECT.iam.gserviceaccount.com`. Act as one via a short-lived OAuth token or
  a downloadable key pair (Google recommends against keys). Key trust-model fact:
  **any SA can be attached to any supported resource, with no trust policy** — unlike
  an AWS role. So `iam.serviceAccounts.actAs` (+ a launch permission) is GCP's
  `iam:PassRole` analog; full chain catalog → `references/iam-privesc-orgpolicy.md`.
- **Workload Identity Federation (WIF)** lets an external OIDC/SAML identity exchange
  its token for short-lived GCP credentials via a pool+provider, no key download. The
  trust boundary is how narrowly the provider `--attribute-condition` and the SA's
  `roles/iam.workloadIdentityUser` binding scope the principal set — a bare
  `principalSet://.../*` wildcard (vs a specific `attribute.repository/{org}/{repo}`)
  is the misconfiguration to hunt. Abuse chain → `references/iam-privesc-orgpolicy.md`.
