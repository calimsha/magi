---
name: cloud-gcp-methodology
description: "GCP and Google Workspace: service-account escalation, deny policies, PAB and VPC-SC perimeters, metadata tokens, GKE, BigQuery, Vertex AI and Gemini API keys. Covers permission-graph mapping without a bulk-dump API (per-resource IAM reads, Cloud Asset Inventory, testIamPermissions, access-scopes vs IAM roles), resource-hierarchy/identity basics (Org→Folder→Project, service-account actAs, WIF, PAB), cost/blast-radius sign-off, reachability-driven severity framing, an IAM-first testing order, and routing to per-service deep references — IAM/service-account-impersonation/actAs privesc, Compute Engine/GKE/Cloud Run, serverless & build pipelines (Functions/Cloud Build/Composer/Apigee), Storage/BigQuery/Cloud SQL/Vertex AI data, Workspace domain-wide-delegation bridge, and SCC/Logging detection. Use for ANY GCP engagement — scoping, deciding what to test after IAM recon, judging sign-off, or reaching a specific GCP technique (this spine routes to the reference that covers it)."
cwe: [CWE-200, CWE-269, CWE-284, CWE-306, CWE-522, CWE-778]
---

# Cloud GCP Methodology — Routing Spine & Engagement Guidance

**Operator-provisioned tools:** check `command -v gcloud`, `command -v gsutil`, `command -v bq`.
These commands are absent from the Exegol FULL image; if missing in the assigned pod, hand back the
exact prerequisite. Workers never install tools (core.md §5).

The GCP corpus's **single entry point**: engagement judgment plus an IAM-first testing order
routing to per-service references, loaded only when a service surfaces (after prerequisite
IAM enumeration; each reference lists its companions).

## Reference Index

| Reference | Covers |
|---|---|
| `references/iam-enumeration-primer.md` | **Always first.** Read-only: identity primer + IAM enum and permission-testing (Cloud Asset Inventory, `testIamPermissions`, service-account existence, WIF over-trust) |
| `references/iam-privesc-orgpolicy.md` | IAM privesc catalog (SA impersonation, `actAs` confused-deputy, service agents, federation provider administration, custom-role self-escalation, hierarchy-wide setIamPolicy), Org Policy/Resource Manager abuse. Open when the identity can deploy code, or a federation pool is bound |
| `references/iam-guardrails.md` | IAM Conditions and tags, deny policies, Principal Access Boundaries, VPC Service Controls. Open when one of them is on a chain's path, before scoring it blocked or live |
| `references/identity-oauth.md` | An `AIza...` key in a bundle or repository (Gemini, Vertex AI), a group you can join or manage, OAuth client/IAP configuration, Service Usage API, domain-wide delegation, a principal's existence through a binding error |
| `references/kms-secrets.md` | Cloud KMS + Secret Manager — key/secret access, policy abuse, exfil |
| `references/compute-engine.md` | Compute Engine (metadata credential theft, startup-script/metadata abuse, OS Login, disk/snapshot/image looting, VPC firewall enum) |
| `references/compute-gke-cloudshell.md` | GKE IAM-side access, Cloud Shell/Workstations |
| `references/compute-appengine-cloudrun.md` | App Engine, Cloud Run |
| `references/serverless-functions.md` | Cloud Functions |
| `references/pipelines-build-deploy.md` | Cloud Build, Cloud Deploy, Artifact Registry, Source Repositories, Deployment Manager |
| `references/pipelines-orchestration.md` | Workflows, Batch, Scheduler, Tasks, Cloud Composer/Airflow, Apigee |
| `references/storage-data.md` | GCS (enum/IAM abuse/bucket takeover), Pub/Sub, Cloud DNS |
| `references/databases.md` | BigQuery/Bigtable/Spanner, Cloud SQL/Firestore/Filestore/Memorystore; a table you can write that another identity's scheduled query or pipeline reads |
| `references/firebase-dataml.md` | A `google-services.json` or Firebase config in an app or bundle (unauthenticated client-side surface), Dataflow/Dataproc/Vertex AI |
| `references/workspace-pivoting-persistence.md` | Workspace — domain-wide delegation, Groups→GCP-IAM pivoting, persistence/post-ex |
| `references/workspace-appsscript-phishing-bridge.md` | Apps Script abuse, phishing, GCDS/GCPW/Admin Directory Sync bridge |
| `references/security-detection-scc-logging.md` | Security Command Center, Cloud Logging (audit-log split, log router/sinks, coverage reduction). **Consult before anything noisy.** |
| `references/security-detection-monitoring.md` | Cloud Monitoring, Stackdriver telemetry. **Consult before anything noisy.** |

**Arriving with a recovered credential** (SSRF'd metadata response, leaked SA key, OAuth
token): `references/compute-engine.md` for the metadata-server origin and the access-scope vs
IAM-role split, then the permission-graph mapping below — never act before the graph is known.

## General Approach: Map the Permission Graph Before You Act

Every `cloud-gcp-*` skill assumes a starting identity (leaked SA key, OAuth token,
SSRF'd metadata response). **There is no single bulk-dump call.** IAM policy is bound
per-resource, so "what can this principal do" means walking the hierarchy and calling
`get-iam-policy` at each level.

- **Cloud Asset Inventory is the closest bulk equivalent.**
  `cloudasset.assets.searchAllIamPolicies`, `analyzeIamPolicy`, `searchAllResources`
  build an org/project-wide view in a few calls when the identity has access.
  Toolkit → `references/iam-enumeration-primer.md`.
- **`testIamPermissions` probes specific permissions without policy-read access** —
  the fallback when Asset Inventory and per-resource `get-iam-policy` are restricted.
  Ask "can I do X" directly.
- **VPC-SC is invisible to IAM probes.** `testIamPermissions`/Asset Inventory answer IAM
  only — a service perimeter can deny a fully valid token. Before scoring a chain that
  touches a protected service, confirm with one real read-only call or the dry-run
  violation log (`references/iam-guardrails.md`).
- **Access scopes vs. IAM is a two-lock system — check both.** A token from an
  instance's attached SA is capped by whichever is narrower: the SA's IAM role, or
  the instance's access scopes. Broad IAM (`compute.instanceAdmin`) still can't act
  beyond a narrow scope (`compute.readonly`); conversely `cloud-platform` scope does
  **not** bypass IAM — it only lets the request reach the API; IAM still authorizes it.
- **MFA protects login, not token reuse.** A valid OAuth token (stolen/phished/
  metadata-pulled) works against CLI/API without re-triggering MFA while valid.

## Resource Hierarchy, IAM & Identity Basics

Before reading an IAM binding, policy, role, PAB policy or Workload Identity Federation
trust, open `references/hierarchy-identity-basics.md` (hierarchy, role types, PAB, Org Policy,
service-account actAs model, WIF). Attacks → `references/iam-privesc-orgpolicy.md`;
Workspace-side user/group management → `references/workspace-pivoting-persistence.md`.

## GCP-Specific Engagement Guidance

GCP's main risk is uncontrolled cost and resource sprawl, with an org-wide
identity axis on top. Flag and get sign-off before running:

- **Compute / data-pipeline demos**, **mass resource creation** for boundary-probing,
  **BigQuery / GCS cost-heavy operations** — each bills or sprawls until torn down;
  per-item detail → `references/signoff-detail.md`.
- **Anything from `references/security-detection-scc-logging.md` or `references/security-detection-monitoring.md`
  that mutes/disables/blinds SCC findings, Logging sinks, or Monitoring alerting** — same sign-off category.
- **What deletes, overwrites or locks data** (a bucket removed to take its name, KMS import-and-replace) —
  a `destructive` gate (core.md §2). `testIamPermissions` and what still writes there are proof enough.
- **Org-level identity actions** — an org-level `setIamPolicy`, or touching
  `gcp-organization-admins`, has the blast radius of an AWS management-account or Azure
  root-management-group compromise; treat proving reachability there as its own sign-off step.

Rule: **prove reachability with `testIamPermissions` or a Cloud Asset Inventory read**
wherever sufficient — cheaper and quieter than creating the key/binding/resource. Use a
minimal-footprint proof (smallest machine/job, shortest lifetime, torn down immediately)
only when reads can't establish the finding, and say so first. Track and confirm teardown at close-out.

## GCP-Specific Severity Framing

Baseline tiers and marginal-capability caps: `skill_ref('web-methodology', 'severity')`. The GCP delta:

- **A demonstrated privesc chain to an Organization Admin-equivalent principal, or to
  Owner on a reachable project, is Critical regardless of hop count** — reaching org-level
  `setIamPolicy` or project Owner puts reachable resources **within potential blast radius**,
  not in scope. Confirm explicit authorization before following discovered projects,
  accounts or tenants, and request applicable `scope` or `new-host` gates for new destinations.
- **Reachability, not the raw grant, drives severity.** An over-permissioned binding
  nothing can reach (no valid principal resolves to it, or blocked by a PAB, an Org Policy
  constraint, or a VPC Service Controls perimeter) is a real finding (least-privilege
  hygiene) but not Critical — score it on its own terms; reserve Critical for a demonstrated (or sign-off-gated-last-hop) chain.

## Suggested Testing Order

Start with `references/iam-enumeration-primer.md` regardless of starting credential — nearly
everything chains through IAM (`iam.serviceAccounts.actAs`, an impersonated SA, a WIF binding):

1. **`references/iam-enumeration-primer.md`** — always first (privesc catalog in
   `references/iam-privesc-orgpolicy.md`). Build the permission picture (Cloud
   Asset Inventory, per-resource reads, `testIamPermissions`), check direct IAM privesc,
   note every service/resource the identity reaches. `service-<n>@` members with agent
   roles, or a federation pool bound to an account → the privesc catalog; a deny policy,
   PAB, conditional or tag-conditioned binding, or perimeter → `references/iam-guardrails.md`.
2. **Compute found** → `references/compute-engine.md` (Compute Engine/OS Login/disks),
   `references/compute-gke-cloudshell.md` (GKE/Cloud Shell/Workstations),
   `references/compute-appengine-cloudrun.md` (App Engine/Cloud Run). **Serverless/pipeline
   found** → `references/serverless-functions.md` (Functions),
   `references/pipelines-build-deploy.md` (Cloud Build/Artifact Registry/Source
   Repositories/Deployment Manager), `references/pipelines-orchestration.md`
   (Workflows/Batch/Scheduler/Tasks/Composer/Apigee). **Storage/data found** →
   `references/storage-data.md` (GCS/Pub-Sub/DNS), `references/databases.md` (BigQuery/
   Bigtable/Spanner/Cloud SQL/Firestore/Filestore/Memorystore), `references/firebase-dataml.md`
   (Firebase/Dataflow/Dataproc/Vertex AI).
3. **`references/workspace-pivoting-persistence.md` if Google Workspace is in scope**
   (Apps Script/phishing/directory-sync bridge in `references/workspace-appsscript-phishing-bridge.md`)
   — domain-wide delegation and the directory-sync bridge can turn a GCP/Workspace foothold
   into the other, or into on-prem AD/Entra.
4. **`references/security-detection-scc-logging.md` *before* anything noisy** (Monitoring:
   `references/security-detection-monitoring.md`) — know SCC/Logging/Monitoring coverage and
   blind spots first.

**GKE boundary.** IAM-side GKE access → `references/compute-gke-cloudshell.md`; in-cluster →
`skill_ref('kubernetes-methodology', 'rbac-privesc')`.

| What is seen | The lead's question | Open |
|---|---|---|
| A permission that acts as, impersonates or signs for a service account, or sets an IAM policy | which identity above this one does it give | `references/iam-privesc-orgpolicy.md` |
| An instance, a function, a Cloud Run service or a build trigger | what identity runs it, and can this one change what it runs | `references/compute-engine.md`, `references/compute-appengine-cloudrun.md`, `references/serverless-functions.md`, `references/pipelines-build-deploy.md` |
| A bucket, a dataset or a secret this principal can read | what does it hold that the principal's task does not need | `references/storage-data.md`, `references/databases.md`, `references/kms-secrets.md` |
| An `AIza...` key or a Firebase config | what does it open to a client with no account of its own | `references/identity-oauth.md`, `references/firebase-dataml.md` |
