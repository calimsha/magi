
# Kubernetes Matrix Persistence (Identity) — Tokens, Kubeconfigs, Client Certificates, RBAC and Cloud Identity Bindings

Operator-provisioned tools used here: check `command -v kubectl jq openssl falco`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology`. File-specific: these are the Threat Matrix for Kubernetes columns the attack references do not carry, written as
**control checks**: could this identity do it, would admission stop it, would it be recorded and alerted. Method, verdict vocabulary, the admission probe set (P1–P9), the inert
fixture pod and the registration/removal protocol → `references/control-inventory.md` (tiers, verdicts, inventory) and `references/control-probes-proof.md` (probes, proof); read them first.

**The three levers.** *Prevent*: the exact `can-i` calls and the admission probes that settle `allowed` / `prevented:<layer>`. *Detect*: the audit record, the rule that would key on it, the known gap. *Proof*: the smallest inert, registered fixture, or "control check only".

## Persistence

### ServiceAccount tokens, kubeconfigs and client certificates (MS-TA9016, T1528; kubeconfig MS-TA9003)

Persistence here is a credential that outlives the pod or the role binding you would clean up.

- **Prevent / inventory.** The four credential shapes and what bounds each:

| Shape | Bounded by | Control check |
|---|---|---|
| Projected pod token | invalid once the pod is deleted (60 s after its deletion timestamp), time-limited | `automountServiceAccountToken` left on for pods that do not call the API |
| `TokenRequest` (`kubectl create token --duration`) | its expiry | `can-i create serviceaccounts --subresource=token -n <ns>` |
| Legacy token Secret (`kubernetes.io/service-account-token`) | **never expires**, removed only with the ServiceAccount | `can-i create secrets -n <ns>`; do any exist: `kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token -o json \| jq 'del(.items[].data)'` (listing returns values: pipe through `del` before anything is stored) |
| Client certificate via CSR | valid until expiry, **cannot be revoked**; default signer lifetime 1 year, CSR `expirationSeconds` minimum 600 | `can-i create certificatesigningrequests`, `can-i update certificatesigningrequests/approval`, `can-i approve signers` |

  A held kubeconfig: `kubectl config view -o json | jq '[.users[] | {name, auth: (.user | keys)}]'` shows whether it carries a static `token`/`client-certificate-data` or an `exec` provider (secrets stay redacted without `--raw`). Static credentials in a kubeconfig are the persistence-relevant finding; the API endpoint's network restriction is in `references/matrix-evasion-credentials.md` § Connect from a proxy server.
- **Detect.** Audit `serviceaccounts/token`, `secrets` create of that type, and `certificatesigningrequests` (create, `approval` update). A certificate-authenticated caller appears under its certificate CN: baseline `user.username` values from the audit log and alert on a first-seen name.
- **Proof** (owned namespace, fixture ServiceAccount `mx-<id>-sa` with **no bindings**): `kubectl create token mx-<id>-sa --duration=10m` (token stays in memory, never written); optionally the legacy Secret for that SA (register it); an **unapproved** CSR (`openssl req … -subj "/CN=mx-<id>"`, `signerName: kubernetes.io/kube-apiserver-client`, `expirationSeconds: 600`, `usages: [client auth]`), deleted by name. Never approve a CSR: that mints a credential that cannot be revoked.

### RBAC bindings: roles, bindings, aggregation (MS-TA9019; ATT&CK T1098.006)

Adding rights that survive the foothold.

- **Prevent.** `can-i create|update|patch rolebindings,clusterrolebindings,roles,clusterroles`; `can-i bind clusterroles`, `can-i escalate clusterroles`, `can-i impersonate users`. A binding's `roleRef` is immutable but **`update` on an existing binding manages its subjects**; creating or updating a binding still requires holding every permission of the referenced role, or `bind` on it, so the grant is only as large as the writer's own rights plus any `bind`/`escalate`. **Aggregated ClusterRoles**: a ClusterRole labelled `rbac.authorization.k8s.io/aggregate-to-admin|edit|view: "true"` is merged into the built-in `admin`/`edit`/`view` for everyone holding them: check who can create labelled ClusterRoles, because the extra rights reach holders who never saw a binding change.
- **Detect.** Falco `k8saudit` rules: `K8s RoleBinding Created`, `K8s ClusterRoleBinding Created`, `Attach to cluster-admin Role`, `ClusterRole With Wildcard Created`, `ClusterRole With Write Privileges Created`, `ClusterRole With Pod Exec Created`, `System ClusterRole Modified/Deleted`. Gaps in the rule text: `Attach to cluster-admin Role` is `clusterrolebinding and kcreate` (a **RoleBinding** to `cluster-admin`, and an **update** that adds a subject, do not match); the role rules key on `create` and on rule contents, not on the aggregation label.
- **Proof.** Owned namespace only: a RoleBinding `mx-<id>-rb` granting the fixture SA the built-in `view` ClusterRole **within the owned namespace**, removed by name. ClusterRoleBindings and aggregated ClusterRoles are dry-run only: they act cluster-wide the moment they exist.

### Cloud identity bindings (IRSA, EKS Pod Identity, Azure Workload ID, GKE Workload Identity, EKS access entries)

- **Prevent.** In-cluster: `can-i patch serviceaccounts -n <ns>` (the annotations `eks.amazonaws.com/role-arn`, `iam.gke.io/gcp-service-account`, `azure.workload.identity/client-id` drive the binding); `can-i update configmaps -n kube-system` for the EKS `aws-auth` ConfigMap. Cloud side: who can change the trust policy, create EKS access entries, or federate a credential; on EKS the cluster creator keeps a **permanent** `cluster-admin` unless `bootstrapClusterCreatorAdminPermissions` was set to false.
- **Detect.** In-cluster audit on `serviceaccounts` patches and `configmaps` in `kube-system` (`Request` level to see the annotation or mapping); cloud-side audit for IAM, EKS access-entry and federation changes. A hand-built EKS kubeconfig reaches the API server without any AWS API call, so only the EKS control-plane audit log shows it (`skill_ref('cloud-aws-methodology', 'containers-eks')`).
- **Proof.** Annotate the **fixture** ServiceAccount with a role/identity that does not exist (`…:role/mx-nonexistent`) and remove the annotation: it proves RBAC, annotation policy and audit with no cloud-side change. Cloud-side trust-policy and access-entry edits are out of scope here → `skill_ref('cloud-aws-methodology', 'containers-eks')`, `skill_ref('cloud-azure-methodology', 'compute-containers')`, `skill_ref('cloud-gcp-methodology', 'compute-gke-cloudshell')`.

## Next steps

- Method, probes, verdict vocabulary, fixture protocol → `references/control-inventory.md`, `references/control-probes-proof.md`
- Persistence through workloads (backdoor controller, sidecar, hostPath, CronJob, webhook, static pod, image) → `references/matrix-persistence-workloads.md`
- Attack-side tradecraft for the same primitives (token theft, RBAC escalation) → `references/rbac-privesc.md`, `references/node-escape-postex.md`
- Cloud-side binding mechanics and cloud audit → `references/cloud-identity.md`
- Turning a `logged-not-detected` row into a rule with fixtures → `skill_load('detection-engineering')`
