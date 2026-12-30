---
name: cloud-methodology
description: "Cloud assessment routes AWS, Azure and GCP testing and explains cross-provider IAM, metadata credentials and account boundaries. Top-level index for the entire cloud-* family — routes to the three provider methodology skills (cloud-aws-methodology, cloud-azure-methodology, cloud-gcp-methodology). Names recurring cross-provider concepts: IAM/role privilege-boundary models (privesc chains through creating/attaching/impersonating a more-privileged identity), metadata/service-identity SSRF-to-instance-credential theft (AWS IMDS, Azure IMDS, GCP metadata server, DigitalOcean, IBM Cloud), and account/subscription/project/org boundary hierarchies (reaching the root/management identity is the top-severity finding). Brief pointers into thinner DigitalOcean and IBM Cloud material. Use when the provider isn't known or spans multiple, when routing to a provider methodology skill, or when a cross-provider concept needs a name."
cwe: [CWE-269, CWE-918]
---

# Cloud Methodology — Top-Level Family Index

## Scope and Authorization

Cloud account, tenant and project IDs have no typed scope entry. Named provider API
hosts are destinations: the scope check applies declared scope and operator rules,
then gates, refuses or allows unknown hosts according to the engagement's
unknown-host policy. A provider CLI (`aws`, `az`, `gcloud`, `gsutil`, `bq`, `roadtx`,
`azurehound`) whose line names no endpoint is read as reaching its provider's API
host (for `aws`, `amazonaws.com`), so an undeclared provider meets that policy; a
line that names its endpoint reaches that host. Before the first call to a provider,
ask the `scope` gate for its API host by name (`gate_request(kind="scope", host=…)`),
and name the endpoint where the CLI has the option. Shared API hosts do not enforce
an account boundary. Reachability is not authorization: confirm explicit RoE/scope
authorization before following discovered accounts, projects or tenants. Request
the applicable `scope` or `new-host` gate for new destinations; an ID alone is not
a host and must be handed back for operator authorization.

## Provider Family Index

Each is a family index (general approach, hierarchy/identity basics, engagement
guidance, severity framing, testing order, technique index) — start there once
the provider is known:

- **`cloud-aws-methodology`** — AWS. `iam:GetAccountAuthorizationDetails` bulk permission dumps, SCP/RCP guardrails, account/Organization hierarchy.
- **`cloud-azure-methodology`** — Azure. Azure-RBAC/Entra-ID dual-permission split, tenant/management-group/subscription hierarchy, on-prem AD hybrid-identity bridge blast radius. M365/SaaS post-exploitation (Exchange Online mail, SharePoint/OneDrive, Teams, Purview eDiscovery) routes via `skill_ref('cloud-azure-methodology', 'm365')`.
- **`cloud-gcp-methodology`** — GCP. Per-resource IAM reads (no bulk-dump API), Cloud Asset Inventory as the closest equivalent, Organization/Folder/Project hierarchy, Workspace bridge.

## Cross-Provider Concepts

- **IAM/role privilege-boundary models.** Every provider reduces to a triple —
  principal, policy/role, resource/scope — and privesc almost always chains through
  *creating, attaching, or impersonating* a more-privileged identity:
  AWS `iam:PassRole`, Azure `Microsoft.Authorization/roleAssignments/write`,
  GCP `iam.serviceAccounts.actAs`.
- **Metadata/service-identity patterns.** Compute fetches its attached identity's
  credentials from an HTTP endpoint reachable only from the instance. The request
  requirements differ, and they decide whether a given SSRF sink can reach it:
  AWS IMDS (`169.254.169.254`) answers a plain GET under IMDSv1, but IMDSv2
  needs a token obtained with a PUT and replayed in a header. Azure IMDS (same
  address) needs `Metadata: true` and rejects requests carrying `X-Forwarded-For`.
  GCP's metadata server (`metadata.google.internal`) needs `Metadata-Flavor: Google`
  and also rejects `X-Forwarded-For`. DigitalOcean droplet metadata documents plain
  GETs with no header (it serves `user-data`, which can hold secrets, rather than
  an IAM token). IBM Cloud VPC metadata is disabled by default per instance; when
  enabled it needs an identity token obtained with a PUT (`Metadata-Flavor: ibm`)
  sent as `Authorization: Bearer`. SSRF consequence: a GET-only sink with no
  header control reaches only IMDSv1 and DigitalOcean; the others need header
  (and for AWS IMDSv2/IBM, PUT) control. Per-provider request shapes and the
  confirm-impact bar: `skill_ref('web-injection-ssrf', 'metadata-endpoints')`.
- **Cross-account/subscription/project/org boundaries.** Container hierarchy above
  the resource (AWS Org → account; Azure tenant → mgmt group → subscription → RG;
  GCP Org → folder → project; DO team → project; IBM enterprise → account → RG).
  The single highest-severity finding is usually reaching the identity at the top
  (management account, root management group, GCP Org Admin, DO team Owner, IBM
  account owner) — "reachability drives severity" tips from "Critical for this
  account" to "Critical for everything under it."

## Thin-Coverage Providers

Hierarchy and credential-shape orientation only — there is no
service-level testing material for either provider; treat that as an
operator-handed prerequisite (engagement-specific research against vendor
documentation), not something to improvise from this section:

- **DigitalOcean** — hierarchy User → Team → Project (a DO project is a grouping
  container, not a policy-attachment point); team roles Owner/Biller/Member (Owner =
  full access). Credential shapes: personal access tokens (`dop_v1_...`) whose
  scope is chosen at creation (read-only `api:read`, full `api:write`, or custom
  per-endpoint scopes; not editable afterwards, so read the token's scopes rather
  than assuming), Spaces access keys (S3-equivalent), OAuth apps, Functions auth token.
- **IBM Cloud** — hierarchy Enterprise → Account → resource groups, with **Trusted
  Profiles** as the AWS-role/GCP-service-account equivalent (assignable to a VM,
  metadata-fetched, or usable by an external IdP) and **Service IDs** as the
  API-key-driven app-to-app equivalent. Access Groups bundle principals under shared
  Access Policies.

**Confidential computing** is excluded.

## Next steps

| What is seen | The lead's question | Open |
|---|---|---|
| A provider's identity on a host, while the provider's steps are not in force | whose is it and what may it do: the `scope` gate for the provider's API first | the provider's skill: `skill_load('cloud-aws-methodology')`, `skill_load('cloud-azure-methodology')`, `skill_load('cloud-gcp-methodology')` |
| A credential or token read from a metadata service through a web request (SSRF) | which role is it and what does it unlock, under that provider's read-before-you-act order | `skill_ref('cloud-aws-methodology', 'compute-ec2-access')`, `skill_ref('cloud-azure-methodology', 'compute-vms')`, `skill_ref('cloud-gcp-methodology', 'compute-engine')`; the web-side confirmation: `skill_ref('web-injection-ssrf', 'metadata-endpoints')` |
| A directory token (Entra ID, Google Workspace) | which mail, files and chats do its workload permissions reach, beside its directory and resource roles | `skill_ref('cloud-azure-methodology', 'm365')`, `skill_ref('cloud-gcp-methodology', 'workspace-pivoting-persistence')` |
