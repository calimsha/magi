---
name: kubernetes-methodology
description: "Kubernetes and OpenShift assessment: RBAC and workload attacks, admission bypass, and allow-or-detect control validation of the threat matrix. Routing spine for the Kubernetes corpus: enumeration basics (kubeconfig/ServiceAccount tokens, auth can-i --list, 'hot pod'), an outside-in testing order, and routing to references on exposure and in-pod attacks, the RBAC privilege-escalation catalog, pod-to-node escape, admission (Kyverno/OPA/webhook) bypass, workload-to-cloud-identity bindings (GKE Workload Identity, AWS IRSA/EKS Pod Identity, Azure Workload ID, node IMDS), OpenShift SCC, and control validation of Persistence, Defense Evasion, Credential Access, Collection and Impact with inert registered fixtures. Use for ANY Kubernetes or OpenShift engagement, including a purple-team or 'would we detect this' question about a cluster; standalone Docker and runtime escapes are in containers-methodology."
cwe: [CWE-250, CWE-269, CWE-284, CWE-306, CWE-778]
---

# Kubernetes Methodology — Routing Spine & Engagement Guidance

Operator-provisioned tools used here: check `command -v oc kubectl kubeletctl websocat peirates trivy jq falco kubescape kubectl-who-can`. Which of them exist differs per pod: record the ones that do not, and do not claim the coverage they would give.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

## Reference Index

| Reference | Covers |
|---|---|
| `references/background.md` | Control plane, node components, objects, PKI; RBAC objects, verb mapping, additive grants, constrained impersonation |
| `references/exposure-in-pod.md` | 10250, 2379 or a NodePort answers: service/infrastructure exposure enum, in-pod attacks, NetworkPolicy checks, a shared GPU, node DoS, kubelet API auth/authz + WebSocket bypass |
| `references/rbac-privesc.md` | A token or kubeconfig in hand: the dangerous verb/resource catalog (pods, exec, secrets, token, CSR, nodes/proxy, webhooks, `escalate`/`bind`) |
| `references/node-escape-postex.md` | `create` on pods, or a node reached: pod-to-node escape variants, node/cluster post-ex (every pod's token, etcd, cloud pivot) |
| `references/policy-bypass.md` | A webhook, Kyverno or Gatekeeper refuses the object: webhook and policy bypass, ESO secret theft, SecurityContext review |
| `references/controller-authority.md` | **Open when you may write an object a policy engine, operator or ingress controller acts on**: tenant paths and pod specs run with the controller's account, controller-only annotations, config injection through annotations |
| `references/cloud-identity.md` | GKE Workload Identity, AWS IRSA/EKS Pod Identity, Azure Workload ID, the node as a cloud VM, pod certificates, mesh certificate SANs (`istio-csr` or a custom mesh CA) |
| `references/openshift-scc.md` | `oc` orientation, SCC enum, run-level label and privileged-namespace bypass |
| `references/openshift-escalation.md` | You may create ServiceAccounts or projects, or Build on a Jenkins job: missing-SA inheritance, Tekton pipeline-SA, Jenkins build-pod override |
| `references/control-inventory.md` | **Method for "would it be allowed or detected".** Tiers, verdict vocabulary, read-only inventory of audit/admission/RBAC/runtime sensors |
| `references/control-probes-proof.md` | Admission dry-run probes (P1–P9), inert fixture pod, register→observe→remove→read-back protocol, report |
| `references/matrix-persistence-workloads.md` | Control checks: backdoor controller, sidecar, hostPath, CronJob, webhook, static pod, implanted image |
| `references/matrix-persistence-identity.md` | Control checks: SA tokens/kubeconfig/certs, RBAC bindings, cloud identity bindings |
| `references/matrix-evasion-credentials.md` | Control checks: clear logs, delete Events, proxy, weakening controls; Secret reads, config credentials |
| `references/matrix-collection-impact.md` | Control checks: `kubectl cp`, checkpoint, registry images; destruction, mining, DoS (never executed) |

## Enumeration Basics

**Where credentials live.** On a compromised host with `kubectl` configured, check `$KUBECONFIG`/`~/.kube/config` first. Inside a compromised **pod**, a projected ServiceAccount token is normally mounted at `/var/run/secrets/kubernetes.io/serviceaccount/` (`token`, `ca.crt`, `namespace`) — every pod gets its namespace's `default` ServiceAccount unless its spec specifies another. Projected tokens are short-lived and auto-rotating; long-lived token Secrets may still exist on older clusters — check for them separately. A pod running with a privileged ServiceAccount is a **"hot pod"** — prioritize it.

**Access posture.** The API server is directly reachable (internet-exposed or an internal segment), or enumeration runs *through* an existing foothold: tunnel `kubectl`/`curl` through a compromised pod or host.

**Permission discovery**: `kubectl auth can-i --list` (or the `SelfSubjectRulesReview` API call directly, when only `curl` is available) shows what a held credential can do. `get`/`list`/`watch` are distinct RBAC verbs mapping to distinct HTTP request shapes — holding one doesn't imply the others. Architecture and RBAC-model background: `references/background.md`.

**OpenShift** adds **Security Context Constraints (SCC)**, an admission-time policy layer on top of RBAC, and the `oc` CLI. If `oc` or `openshift.io/*` annotations are present, layer SCC checks on every step.

## Threat-Matrix Column Routing

The Threat Matrix for Kubernetes columns, and where each is covered (ATT&CK v20's Containers matrix splits Defense Evasion into Stealth and Defense Impairment):

| Column | Attack-side tradecraft | Control check: allowed or detected? |
|---|---|---|
| Initial Access | `references/exposure-in-pod.md` | implanted image: `references/matrix-persistence-workloads.md` |
| Execution | `references/exposure-in-pod.md`, `references/rbac-privesc.md` (exec, ephemeral containers, new pods) | sidecar injection: `references/matrix-persistence-workloads.md` |
| Persistence | static pods, DaemonSet token deposit, webhook primitives: `references/node-escape-postex.md`, `references/rbac-privesc.md` | `references/matrix-persistence-workloads.md`, `references/matrix-persistence-identity.md` |
| Privilege Escalation | `references/rbac-privesc.md`, `references/node-escape-postex.md`, `references/policy-bypass.md`, `skill_ref('containers-methodology', 'docker-privileged-escape')` | admission probes: `references/control-probes-proof.md` |
| Defense Evasion | — | `references/matrix-evasion-credentials.md` |
| Credential Access | secrets, tokens, etcd, CSR, ESO: `references/rbac-privesc.md`, `references/node-escape-postex.md`, `references/policy-bypass.md` | `references/matrix-evasion-credentials.md` |
| Discovery, Lateral Movement | `references/exposure-in-pod.md` (kubelet, CoreDNS, ARP), `references/node-escape-postex.md` (node token harvest); `references/cloud-identity.md` | — |
| Collection, Impact | — | `references/matrix-collection-impact.md` (Impact: control checks, never executed) |

## Suggested Testing Order

Run Kubernetes engagements outside-in — network exposure, workload foothold, cluster and cloud compromise:

1. **External/infrastructure exposure** — enumerate reachable Services, Ingress/Gateway routes, and raw infrastructure ports (kube-apiserver, etcd, kubelet, cAdvisor, NodePort range) per `references/exposure-in-pod.md`.
2. **Get inside a workload** — via an exposed vulnerable service, a leaked credential, or direct pod-creation access if already holding a cluster credential.
3. **Enumerate what that foothold can do** — `kubectl auth can-i --list`, projected SA token contents, the RBAC model in `references/background.md`.
4. **If an admission-control policy engine (Kyverno, OPA Gatekeeper) or a hardened `SecurityContext` is blocking an otherwise-viable path**, consult `references/policy-bypass.md` before assuming the path is dead. If all you may write is a custom resource, an Ingress or a Gateway, whose controller holds more than you: `references/controller-authority.md`.
5. **Escalate via RBAC** (`references/rbac-privesc.md`) **and/or escape to the node** (`references/node-escape-postex.md`). Before committing to an escape primitive, fingerprint the isolation (`skill_ref('containers-methodology', 'docker-fingerprint')` Step 0) and check runtime and kernel versions against `skill_ref('containers-methodology', 'runtime-escape-advisories')`: a v1-only primitive on a v2 host and a patched n-day are both dead ends.
6. **Check for a cloud-identity binding** on any workload or node reached (`references/cloud-identity.md`) and follow it into the provider's compute reference: `skill_ref('cloud-aws-methodology', 'containers-eks')` / `skill_ref('cloud-azure-methodology', 'compute-containers')` / `skill_ref('cloud-gcp-methodology', 'compute-gke-cloudshell')`.
7. **If the cluster is OpenShift**, layer SCC-aware checks on every step: `references/openshift-scc.md`, then `references/openshift-escalation.md`.
8. **Control validation** — when the scope asks "would we detect or stop this" (purple team, a control review, or the close of an engagement that touched the matrix columns above): run `references/control-inventory.md` (read-only inventory), `references/control-probes-proof.md` (RBAC and admission dry-run probes → registered, inert fixtures in an operator-approved namespace → removal read back), then the techniques of the four `references/matrix-*.md` files. Persistence proofs run only in operator-approved test namespaces with removal verified; destructive and impact techniques stay control checks.

**Completion criterion.** Every in-scope step above carries a recorded result: a reached foothold and its `can-i` list, each RBAC/escape path tried with its verdict (worked, blocked and by which layer, not applicable), cloud-identity bindings found or ruled out, and — under control validation — a verdict pair per technique with fixtures removed and read back.

## Next steps

| What is seen | The lead's question | Open |
|---|---|---|
| A port answers with no credential (`api-anonymous`, `kubelet-anonymous`, `etcd-open`, `dashboard-open`) | what does it let a caller with no credential read or run | `references/exposure-in-pod.md` |
| A right that creates a workload, reads a secret, impersonates or reaches a node | does it reach a node or every secret | `references/rbac-privesc.md`, `references/node-escape-postex.md` |
| Workloads the credential can list | what do their definitions hold (environment, mounts, service accounts) | `references/matrix-evasion-credentials.md` |
| A path a policy engine blocks | is the block whole | `references/policy-bypass.md` |
| A workload bound to a cloud identity | what does that identity reach | `references/cloud-identity.md`, then the provider's skill |

- Runtime/kernel n-days, Docker socket and privileged-container escapes beneath a node → `skill_load('containers-methodology')`
- Write or tune the rule a `logged-not-detected` verdict calls for; replay on fixtures without touching the cluster → `skill_load('detection-engineering')`
- Managed-control-plane audit logs and the control-plane bypass blind spots → `skill_ref('cloud-aws-methodology', 'security-detection-logging')`, `skill_ref('cloud-azure-methodology', 'security-monitoring-sentinel')`, `skill_ref('cloud-gcp-methodology', 'security-detection-monitoring')`
