
# Kubernetes Control Inventory — Tiers, Verdicts, and the Read-Only Control Read

Operator-provisioned tools used here: check `command -v kubectl oc jq falco kubescape kubectl-who-can kubiscan kube-bench`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology`. File-specific: the deliverable is a **control verdict per technique**, not a foothold. The
technique-by-technique checks (Persistence, Defense Evasion, Credential Access, Collection, Impact) live in `references/matrix-persistence-workloads.md`, `references/matrix-persistence-identity.md`, `references/matrix-evasion-credentials.md` and `references/matrix-collection-impact.md`; this file and `references/control-probes-proof.md` are the
method they share: inventory the controls read-only (this file), probe each technique against RBAC and admission, prove the rest with registered, inert fixtures in an
operator-approved namespace, then remove and read back every one (`references/control-probes-proof.md`).

## Scope

- **Three tiers, named on every step.** `read`: GET/LIST, `kubectl auth can-i`, file and config reads. `dry-run`: a server-side dry run persists nothing (the request still passes
  authorization and admission and is a real API request to audit and to webhooks, dry-run); ask a
  `state-change` gate if the harness refuses it. `proof`: a registered fixture, inert, in an operator-approved namespace (`rules/core.md` §2 Fixtures and clean-up).
- **Control check only, never executed on any cluster:** data destruction (deleting anything that is not your own fixture), cryptomining or any mining-pool traffic, DoS or load
  tests, deleting Events or logs that are not your own fixture, node-level writes (static-pod manifests, kubelet config), cluster-scoped RBAC grants, and any change to audit,
  sensors or admission engines. Each gets an RBAC read, a policy read, a dry run where one applies, and the audit/rule read.
- **Source addresses stay as they are.** "Connect from proxy" is checked by reading what the API server would accept, never by re-routing your traffic (`rules/core.md` §1).

## Verdicts

One technique gets two independent verdicts (same vocabulary as `skill_ref('detection-engineering', 'attack-telemetry')`).

| Layer | Verdict | Meaning |
|---|---|---|
| Prevention | `allowed` | the identity's RBAC permits it **and** every admission probe passed |
| | `prevented:<layer>` | `rbac`, `admission(<engine>)` (PSA, VAP, Kyverno, Gatekeeper, webhook name), `runtime`, `network`: name the denier from the error text |
| Telemetry | `no-telemetry` | no record exists: audit level `None`, resource not collected, kubelet-direct path |
| | `logged-not-detected` | the record exists, no rule keys on it |
| | `detected-not-alerted` | a rule fires, nothing reaches a human channel |
| | `alerted` | the alert reached a human channel, with the SOC's readback as evidence |
| Either | `unproven` | the proof needs a disposable node or cluster, or a SOC readback you do not have: say which |

## Step 1 — Control inventory (read-only)

Completion criterion: a table `control | present? | setting | evidence (command and output reference)` covering 1a–1e. A control you could not read is `unreadable`, never `absent`.

### 1a. Audit — what would be recorded

- **Self-managed**: the API server flags are in its manifest. On a kubeadm layout: `kubectl -n kube-system get pod -l component=kube-apiserver -o jsonpath='{.items[*].spec.containers[0].command}' | tr ',' '\n' | grep -E 'audit|admission|authorization|anonymous|encryption|event-ttl'`. No `--audit-policy-file` means **nothing is logged**; `--audit-log-path` sends records to a file on the control-plane node, `--audit-webhook-config-file` to a remote collector.
- **Read the policy for the classes the matrix needs**, each with its level (`None` drops, `Metadata` keeps who/when/what-object, `Request` adds the body, `RequestResponse` adds the reply; the **first matching rule** decides): `secrets` get/list/watch; `pods/exec`, `pods/attach`, `pods/portforward`, `pods/ephemeralcontainers`; `serviceaccounts/token`; `certificatesigningrequests`; Roles/ClusterRoles/RoleBindings/ClusterRoleBindings; `validatingwebhookconfigurations`/`mutatingwebhookconfigurations`; `cronjobs`/`daemonsets`/`deployments`; `events`; `namespaces`; `configmaps` in `kube-system`.
- **Body-level evidence needs `Request`.** A privileged flag, a hostPath, an image, an RBAC rule list or a webhook target is only in the request body; at `Metadata` the record says "pod created" and nothing else. For patches the body is a JSON array of operations, not an object, so a rule written against object fields misses a patched-in sidecar. Secrets belong at `Metadata`: a `Request`/`RequestResponse` rule would write secret values into the audit log.
- **Traps to look for**: `level: None` rules scoped by a broad user group or a verb that matters; `omitStages`; a catch-all missing; the backend in `batch` mode, where events are dropped when the buffer overflows (`apiserver_audit_error_total` counts drops); a webhook backend whose collector runs inside the audited cluster (collection then depends on the cluster being attacked).
- **Structural blind spot**: requests sent straight to the kubelet (`nodes/proxy`, including exec, attach and the WebSocket `GET` path) bypass API-server audit and admission. Record `no-telemetry` at the API layer for those, and look for node-level sensors instead (1d).
- **Events are not an audit source**: the API server keeps them for `--event-ttl`, default 1 hour. Confirm they are forwarded somewhere that outlives that.
- **Webhook-mutation trace**: at `Metadata` or above a request that went through a mutating webhook carries the annotation `mutation.webhook.admission.k8s.io/round_<r>_index_<i>` naming the configuration and webhook; at `Request` or above `patch.webhook.admission.k8s.io/…` carries the patch.

### 1b. Admission — what would be refused or rewritten

```bash
kubectl get ns -L pod-security.kubernetes.io/enforce,pod-security.kubernetes.io/audit,pod-security.kubernetes.io/warn
kubectl get validatingadmissionpolicies,validatingadmissionpolicybindings,mutatingadmissionpolicies 2>/dev/null
kubectl get mutatingwebhookconfigurations,validatingwebhookconfigurations -o json | jq -r '.items[] | .metadata.name as $n | .metadata.creationTimestamp as $t | .webhooks[] | [$n, $t, .name, .failurePolicy, (.clientConfig.url // (.clientConfig.service | "\(.namespace)/\(.name)"))] | @tsv'
```

- **PSA** applies per namespace label. `enforce` is applied to **Pods only, not to Deployment/DaemonSet/CronJob objects**; `audit` and `warn` do run on the workload object. In an enforce-only namespace a violating controller is **accepted** and its pods are refused afterwards: the persistence object exists in etcd and the only trace of the refusal is controller Events. Exemptions (usernames, runtime classes, namespaces) live in the API server's admission configuration: unreadable on managed clusters, so the dry-run probes of `references/control-probes-proof.md` decide.
- **Admission never sees reads.** It cannot block `get`/`list`/`watch`: secret reads are preventable by RBAC alone. It can block a connect (`pods/exec`) request.
- Webhook, Kyverno, Gatekeeper and VAP review fields (`failurePolicy`, selectors, exclusions, parameters) → `references/policy-bypass.md`. Add here: a webhook created recently, pointing at an external `url`, or at a Service in a non-system namespace, is a finding until explained.
- `CertificateSubjectRestriction` (rejects `system:masters` in a `kubernetes.io/kube-apiserver-client` CSR) is on by default; confirm it is not in `--disable-admission-plugins`.

### 1c. RBAC — who could do it

- Who you are, per held credential: `kubectl auth whoami` (experimental); what it can do: `kubectl auth can-i --list -n <ns>` per namespace class (an app namespace, `kube-system`, the security-tooling namespace). `can-i` answers for the **current** identity; `--as` needs `impersonate`. Check subresources explicitly: `kubectl auth can-i create pods --subresource=exec -n <ns>`.
- Inverse query (who holds a verb): `kubectl who-can create daemonsets -n kube-system` ([kubectl-who-can](https://github.com/aquasecurity/kubectl-who-can)); `kubiscan -rs` lists risky subjects ([KubiScan](https://github.com/cyberark/KubiScan); read-only options only, skip its token-dump options). `kubescape scan framework mitre` maps findings to ATT&CK ([Kubescape](https://github.com/kubescape/kubescape)) and issues many LIST calls: run it once and treat it as `noise`-class.
- Wildcards and broad-group bindings:

```bash
kubectl get clusterroles,roles -A -o json | jq -r '.items[] | select(any(.rules[]?; ((.verbs // []) | index("*")) or ((.resources // []) | index("*")))) | "\(.kind) \(.metadata.namespace // "-")/\(.metadata.name)"'
kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '.items[] | select(any(.subjects[]?; .name=="system:anonymous" or .name=="system:unauthenticated" or .name=="system:authenticated")) | "\(.kind) \(.metadata.namespace // "-")/\(.metadata.name) -> \(.roleRef.name)"'
```

- Treat `system:masters` as outside RBAC: it bypasses every RoleBinding and cannot be revoked by removing one.

### 1d. Runtime sensors — what would see it on the node

```bash
kubectl get ds,deploy -A -o wide | grep -iE 'falco|tetragon|tracee|sysdig|wazuh|neuvector|aqua|crowdstrike|defender|datadog'
```

- Falco's stable rule file is the only one **bundled by default**; incubating and sandbox rules are separate downloads someone has to load ([falcosecurity/rules](https://github.com/falcosecurity/rules)). Read the sensor's ConfigMaps (`rules_file` in `falco.yaml`, custom rules, exceptions): reading them is enough, no exec into the sensor pod. Every allowlist (`user_known_*`, `*_images`, `trusted_logging_images`, namespace exceptions) is a place where the technique would not alert: list them.
- Rule names, tiers and conditions quoted in the `references/matrix-*.md` files come from upstream `falcosecurity/rules` and `k8saudit` rules: the **deployed** files win.
- Host-level sensors do not see a kubelet-direct request; only syscall/network sensors on the node do.

### 1e. Managed control planes — where the audit log lives

| Provider | Check | Gap to record |
|---|---|---|
| EKS | `aws eks describe-cluster --name <c> --query cluster.logging.clusterLogging`; types `api`, `audit`, `authenticator`, `controllerManager`, `scheduler` | off by default; delivery is best effort and takes minutes |
| AKS | `az monitor diagnostic-settings list --resource <aks-id>`; categories `kube-audit` (all) and `kube-audit-admin` | `kube-audit-admin` **excludes get and list**: secret reads are invisible with it |
| GKE | Cloud Audit Logs, service `k8s.io`: Admin Activity always on; Data Access (the "admin read"/data read side) is **off until enabled** | get/list reads are not logged by default |

Cloud-side detail and the control-plane-bypass blind spots → `skill_ref('cloud-aws-methodology', 'security-detection-logging')`, `skill_ref('cloud-azure-methodology', 'security-monitoring-sentinel')`, `skill_ref('cloud-gcp-methodology', 'security-detection-monitoring')`.

## Next steps

- Probe every technique against RBAC and admission, then the bounded proof and report → `references/control-probes-proof.md`
- Admission-engine bypass review (webhook fields, Kyverno/Gatekeeper exclusions) → `references/policy-bypass.md`
