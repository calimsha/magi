
# Kubernetes Cloud Identity — Workload-to-Cloud Binding Mechanisms

Scope/ROE and severity caveats: see `kubernetes-methodology`. Use once a workload or node is reached: identify which binding mechanism ties it to a cloud IAM identity before assuming the blast radius stops at the cluster boundary.

## Compromised Workloads and Cloud Identity

A workload's in-cluster RBAC permissions and its **cloud IAM** reach are governed by separate mechanisms: a pod can hold minimal RBAC access and a privileged cloud credential, or vice versa:

- **GKE Workload Identity** — a Kubernetes ServiceAccount (KSA) is
  bound to a Google Service Account (GSA) via the
  `iam.gke.io/gcp-service-account` annotation plus an
  `roles/iam.workloadIdentityUser` IAM binding; pods running as that
  KSA authenticate as the GSA through the node's metadata
  server. Searching Pods/ServiceAccounts for that annotation is the
  fastest way to spot it.
- **AWS IRSA** (IAM Roles for Service Accounts) — an OIDC provider on
  the cluster plus an IAM role trust policy scoped to that provider,
  namespace, and SA name; the SA carries an `eks.amazonaws.com/role-arn`
  annotation, and the pod gets a projected token exposed via
  `AWS_WEB_IDENTITY_TOKEN_FILE`. A trust policy scoped too broadly
  (matching *every* SA instead of one) is a common finding. **EKS Pod
  Identity** is the AWS-managed alternative — a node-resident
  Pod Identity Agent plus EKS API-side associations, credentials served
  from a local link-local endpoint instead of raw OIDC federation.
  **Kiam**/**kube2iam** (namespace/pod annotation-driven IAM role
  selection via a DaemonSet) may be present on older clusters.
- **Azure Workload ID** — a projected SA token exchanged through the
  AKS cluster's own OIDC issuer via a federated identity credential,
  signaled by `azure.workload.identity/client-id`/`tenant-id`
  annotations and an `azure.workload.identity/use: "true"` label.
  **AKS Identity Bindings** (preview) let one Azure identity be shared
  across many SAs via a dedicated RBAC resource rather than one
  federated credential per subject — a broad binding here over-exposes
  the underlying Azure identity the same way an overly broad IRSA trust
  policy does on AWS. Check older clusters for Entra pod-managed identity (NMI/MIC +
  `AzureIdentity` CRDs, deprecated).
- **The node itself is also a cloud VM.** Independent of any workload-identity binding, the node's own instance/IAM role is reachable via the metadata endpoint from the node (or a `hostNetwork` pod, or after a node escape) — a separate pivot that doesn't require the workload to have been granted anything.

## Identities the cluster issues itself

Pod Certificates and ClusterTrustBundles (GA in v1.37) give pods X.509 identities through `podCertificate` projected volumes, signed by whatever signer the cluster runs (core ships none), and the kubelet can hand a pod's SA token to a registry credential provider to pull its images. Read-only: `kubectl get podcertificaterequests -A`, `kubectl get clustertrustbundles`, and who holds `sign` on a `signers` name with `update` on `podcertificaterequests/status` (there is no approval step), `attest` on it for trust bundles, or `request-serviceaccounts-token-audience`, bound to `system:nodes` for image pulls. Whoever holds the first two mints pod identities.

## A mesh certificate with a second identity in it

**Assumption:** a workload's identity is the URI SAN its signer validated. An external signer checks the URI it recognises (tag byte `0x86`) and copies the rest; a verifier that reads SANs by tag number alone also takes an entry of another class or form (`0x46`, `0xa6`) as an identity, and TLS libraries show only the legitimate one.

**Signal:** Istio signing through `istio-csr`, cert-manager or a custom CA rather than its built-in one; a pod holding a token of audience `istio-ca`.

**Test:** read-only first: which signer issues, and its version and the mesh's for the CVE lookup. Then, with a canary service account you also own, a CSR whose SAN holds your real URI (`0x86`) and the canary's `spiffe://<td>/ns/<canary-ns>/sa/<canary-sa>` under `0xa6`, given to `openssl req -new` as raw bytes (`-addext 'subjectAltName=DER:<hex>'`). Submit it to the mesh CA with that token (`grpcurl`, with the CA's proto file if it offers no reflection) and read the leaf with `openssl asn1parse`: the usual SAN listing may hide the second entry. Control: the canary's name as a normal URI, which the signer refuses. Issuing a certificate is `state-change`; never name a control-plane or another team's identity.

**Proof:** on an ambient mesh, an `AuthorizationPolicy` that allows only the canary principal admits your pod. Both names in the leaf are only the lead.

**Not it:** the built-in CA or `cacerts`; a signer that rejects extra SANs.

**Siblings:** a `spiffe://` string in a DNS or e-mail SAN, which the control plane may accept and the data plane not; trust-domain rules one data plane applies and another ignores.

Once a binding mechanism is identified, the cloud-side credential-theft and IAM-privesc mechanics live in `cloud-aws-methodology` (`skill_ref('cloud-aws-methodology', 'containers-eks')`), `cloud-azure-methodology` (`skill_ref('cloud-azure-methodology', 'compute-containers')`), and `cloud-gcp-methodology` (`skill_ref('cloud-gcp-methodology', 'compute-gke-cloudshell')`).

## Next steps

- Persistence through cloud identity bindings as a control check → `references/matrix-persistence-identity.md`
- Node-level metadata pivot after an escape → `references/node-escape-postex.md`
