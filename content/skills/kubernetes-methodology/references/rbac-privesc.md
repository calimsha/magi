
# Kubernetes RBAC Privilege Escalation — Dangerous Verb/Resource Catalog

If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology` (also the RBAC/enumeration background in `references/background.md`). Assumes a held K8s credential (a ServiceAccount token, kubeconfig, or a pod shell with a mounted token). A confirmed cluster-admin escalation is cluster-wide severity. Admission-control bypass → `references/policy-bypass.md`.

## Scope

- **RBAC privesc** — dangerous verb/resource combos (pods/controllers/exec/ephemeralcontainers/secrets/serviceaccounts-token/certificatesigningrequests/coredns-configmap/admission-webhooks/nodes-proxy/scheduling), built-in self-privesc guard + `escalate`-verb bypass.

## RBAC privilege-escalation catalog

Every technique below assumes the four underlying primitives Kubernetes RBAC abuse reduces to: **(1)** impersonate a more-privileged user/group/ServiceAccount, **(2)** create or patch something that runs as a more-privileged ServiceAccount, **(3)** read Secrets (SA tokens are Secrets), **(4)** escape to the node and harvest everything running there. `kubectl auth can-i --list` is the starting enumeration step for all of them.

**Pod/controller creation → attach a privileged ServiceAccount.**
`create` on `pods` (or any pod-template-carrying controller — Deployment,
DaemonSet, StatefulSet, ReplicaSet, Job, CronJob) is enough to stand up
a workload declaring `serviceAccountName: <privileged-sa>` with
`automountServiceAccountToken: true`, then read
`/var/run/secrets/kubernetes.io/serviceaccount/token` from inside it —
`kubectl exec` isn't required, since the pod's own command can
exfiltrate the token on start. A DaemonSet variant deposits that token
on **every node** instead of one. `patch` works the same way against an
*existing* controller that didn't originally have a privileged SA
attached — note `update` and `patch` are separate RBAC verbs (`PUT` vs
`PATCH`), so having one doesn't imply the other. **Pod escape fields**
worth attaching in the same pod spec: `securityContext.privileged:
true`, `hostPID`/`hostNetwork`/`hostIPC: true`, and a `hostPath` mount
of `/` — see `references/node-escape-postex.md` § "Pod-to-node escape techniques" for what to do once one of these
lands.

**`pods/exec`, `port-forward`, and ephemeral containers.**
`kubectl exec -it <pod> -- sh` (target a specific container with `-c`
for multi-container pods; `kubectl cp` a static binary like `busybox` in
first for distroless images with no shell) steals whatever SA token that
pod already carries, or reaches a *privileged* pod as a stepping stone
to a node escape. `kubectl port-forward pod/<name> <local>:<remote>`
reaches an internal-only service (a database, an admin panel) through a
pod that already has network access to it. `update`/`patch` on
`pods/ephemeralcontainers` injects a new container into a running pod —
code execution in that pod's namespace, and a node-breakout primitive if
the ephemeral container's own `securityContext` is set privileged.

**Secrets and token theft.** `list` on `secrets` is functionally `get`
for any REST client with the resulting names. More useful: `create` +
`get` on `secrets`, without needing `impersonate` or direct token-create
rights, lets you mint a **stolen copy of any ServiceAccount's token** in
the *same namespace* by creating a Secret annotated
`kubernetes.io/service-account.name: <target-sa>` with `type:
kubernetes.io/service-account-token` — the control plane populates
`.data.token` automatically once you read the Secret back. Directly
holding `create` on `serviceaccounts/token` (the `TokenRequest` API)
mints a time-bound token for any target SA even more directly. On
legacy pre-1.24 clusters still using auto-created long-lived token
Secrets, the random-suffix naming (`<prefix>-<5-char-suffix>` from a
27-character alphabet, `27^5 ≈ 14.3M` combinations) is brute-forceable
in hours — doesn't apply to modern short-lived projected tokens. An
`EncryptionConfiguration` object/file readable in cleartext can also
directly expose the cluster's at-rest encryption keys if it embeds an
`aesgcm`/`aescbc`/`secretbox` key inline rather than deferring to an
external KMS.

**Node escape via writable `/var/log/`.** A pod with the host's
`/var/log/` mounted can abuse the kubelet's `/logs/` endpoint two ways:
symlink a pod's own log file (`0.log`) to `/etc/shadow` and repeatedly
`kubectl logs <pod> --tail=N` with increasing `N` to exfiltrate it
through error output; or, with `nodes/log` RBAC access, symlink into the
mount toward `/` itself and `curl` the kubelet's `/logs/` path directly
for a full host-filesystem directory listing. If the mount is
`readOnly`, `CAP_SYS_ADMIN` lets you `mount -o rw,remount` it back to
writable — and if the cluster additionally restricts `hostPath` via
`allowedHostPaths: {readOnly: true}`, a PersistentVolume/
PersistentVolumeClaim pointed at the same host path sidesteps that
restriction, since the PV/PVC path isn't subject to the same admission
check.

**Impersonation and the `escalate` verb.** `impersonate` on users/groups/serviceaccounts drives straight through `kubectl --as system:serviceaccount:kube-system:default` or `--as-group system:masters` (equivalently, `Impersonate-User`/`Impersonate-Group` headers on a raw API call). Separately: RBAC normally refuses to let a principal create or update a Role/ClusterRole granting more than they already hold — enforced at the API level even with the RBAC authorizer active — but holding the verb **`escalate`** (or `*`) on `roles`/`clusterroles` bypasses that check entirely. Merely holding `create`/`patch` on `rolebindings`/`clusterrolebindings` does **not** let you bind a Role you don't already hold permissions from. For the `bind` verb exception, check the rule's API group on sight: `rbac.authorization.k8s.io/v1` instead of `rbac.authorization.k8s.io` makes the exception silently not apply.

**CSR / kubelet TLS-bootstrap abuse.** `create` on
`certificatesigningrequests` (or its `/nodeClient` subresource) lets you
request a new node identity's certificate; if the cluster auto-approves
node CSRs (common on managed offerings like GKE's TLS Bootstrap), no
further permission is needed, otherwise `update` on
`certificatesigningrequests/approval` plus `approve` on `signers`
completes it yourself. A node identity can only read secrets for
containers scheduled *on that specific node* — forging the CN for a
specific target node (`/O=system:nodes/CN=system:node:<node-name>`)
targets the node running the container you want.

**Cloud-identity bridges.** **AWS EKS** (legacy auth mode): write
access to the `aws-auth` ConfigMap in `kube-system` maps an arbitrary
IAM role/user to Kubernetes group `system:masters` —
cluster-admin from a cloud IAM grant alone, and a cross-account entry
survives even where `aws eks update-kubeconfig` won't work directly
(`aws eks get-token --cluster-name <full-ARN>` still does, via a
suitably configured kubeconfig `exec` provider). **GKE**: cluster access
can be granted either through GCP IAM
(`container.clusters.get`/`getCredentials`) or by binding Kubernetes
RBAC directly to a GCP principal's email — either path alone is
sufficient, so check both. Full cloud-side credential mechanics for
either path live in `skill_ref('cloud-aws-methodology', 'containers-eks')` and `skill_ref('cloud-gcp-methodology', 'compute-gke-cloudshell')`
respectively.

**CoreDNS ConfigMap poisoning.** `update`/`patch` on the `coredns` ConfigMap in `kube-system` lets you inject a `rewrite name <victim-domain> <attacker-domain>` line directly into the Corefile — cluster-wide DNS MitM with no network position required, the RBAC-driven version of the ARP/DNS-spoofing attacks in `references/exposure-in-pod.md` § Attacking from inside a pod. Check for NodeLocal DNSCache in addition to CoreDNS — its hostNetwork DaemonSet and cache can mean editing CoreDNS alone doesn't cover the whole resolution path.

**Malicious admission controller.** `create`/`update`/`patch` on `ValidatingWebhookConfigurations`/`MutatingWebhookConfigurations` registers your own admission webhook — a **mutating** one can silently rewrite any matching request before it's persisted (swap a container image, inject a sidecar, add a toleration, change the declared ServiceAccount) for every workload the cluster creates from then on — a durable persistence primitive.
Whether the cluster would stop or record such a registration (RBAC, policy on webhook objects, the audit annotations): `references/matrix-persistence-workloads.md`.

**Scheduling abuse.** With `delete` on `pods` (or `create` on
`pods/eviction`) plus the ability to make other nodes unschedulable
(patch `nodes/status` to zero out `allocatable.pods`, or `delete` nodes
outright) and control over a compromised node, force a privileged pod
to be evicted and rescheduled onto the node you already control, then
harvest its token the normal way.

**`services/status` load-balancer hijack (CVE-2020-8554).** `update`/
`patch` on `services/status` lets an attacker set
`status.loadBalancer.ingress.ip` directly, redirecting traffic intended
for that Service's external endpoint — an unfixed design gap, and most
deployed mitigations only address the `externalIPs` variant, not this
one.

## Next steps

- A permission that lets you create or exec pods → pod-to-node escape: `references/node-escape-postex.md`
- Admission-control (Kyverno/OPA) or hardened `SecurityContext` in the way → `references/policy-bypass.md`
- Kubelet and network-position primitives referenced above → `references/exposure-in-pod.md`
