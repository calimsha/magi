
# Kubernetes Matrix Defense Evasion & Credential Access — Control Checks

Operator-provisioned tools used here: check `command -v kubectl jq openssl falco`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology`. File-specific: these are the Threat Matrix for Kubernetes columns the attack references do not carry, written as
**control checks**: could this identity do it, would admission stop it, would it be recorded and alerted. Method, verdict vocabulary, the admission probe set (P1–P9), the inert
fixture pod and the registration/removal protocol → `references/control-inventory.md` (tiers, verdicts, inventory) and `references/control-probes-proof.md` (probes, proof); read them first.

**Naming.** The Microsoft matrix says *Defense Evasion*; ATT&CK v19 split that tactic into **Stealth** (Indicator Removal T1070, Masquerading T1036) and **Defense Impairment** (Disable or Modify Tools T1685). Its Containers matrix has no Collection column: Microsoft maps those techniques to T1530.

**The three levers.** *Prevent*: the exact `can-i` calls and the admission probes that settle `allowed` / `prevented:<layer>`. *Detect*: the audit record, the rule that would key on it, the known gap. *Proof*: the smallest inert, registered fixture, or "control check only".

## Defense Evasion (Stealth and Defense Impairment)

### Clear container logs (MS-TA9021; T1070)

- **Prevent.** Container stdout is kept by the node's runtime and read by `kubectl logs`; clearing it needs node access (an escape, or a writable hostPath on `/var/log`: P3). Application log files inside the container are writable by the app. Control check: are logs shipped off-node (MS-M9020), and who can mount `/var/log`.
- **Detect.** Falco `Clear Log Activities` (**stable**): a write open with `O_TRUNC` under `/var/log` or `/dev/log`, with exceptions for `trusted_logging_images` and `allowed_clear_log_files`; `Delete or rename shell history` is incubating. Read the exception macros in the deployed rules: each entry is an evasion path.
- **Proof.** Inert pod with an `emptyDir` mounted at `/var/log`; truncate **your own canary** `: > /var/log/mx-<id>.log` through `kubectl exec`; read the Falco event. A harness exec has no TTY, so `Terminal shell in container` (needs `proc.tty != 0`) will not fire: note it as a limit of the test, not a finding.

### Delete Kubernetes events (MS-TA9022; T1070): control check only

- **Prevent.** `can-i delete events -n <ns>` and `can-i deletecollection events -n <ns>` per identity. Events live `--event-ttl` (default 1 h) anyway, so the control question is whether they are forwarded off-cluster (MS-M9020), not whether they can be deleted.
- **Detect.** Audit level for `events` deletes (`Metadata` is enough) and an alert on a delete by any non-controller identity. No default Falco `k8saudit` rule covers Events.
- **Proof.** None: the Events of your own fixtures are not registered fixtures, and deleting them is a `destructive` action. The RBAC read and audit-policy read are the evidence.

### Pod and container name similarity (MS-TA9023; T1036.005)

A bare pod named like a controller's pod (`coredns-<random>`), or any pod placed in `kube-system`.

- **Prevent.** `can-i create pods -n kube-system`; probe P6 (admission may refuse the namespace, the name pattern, or neither).
- **Detect.** `Pod Created in Kube Namespace` for `kube-system`/`kube-public` (image allowlist applies). The defender's hunt is structural, not name-based: pods without an owner.

```bash
kubectl get pods -A -o json | jq -r '.items[] | select((.metadata.ownerReferences // []) | length == 0) | "\(.metadata.namespace)/\(.metadata.name)"'
```

- **Proof.** Owned namespace: one inert bare pod named `coredns-<hash>-<5 chars>` plus P6 dry run; ask whether any inventory, Falco or Kubescape check flags it. Delete by name.

### Connect from a proxy server (MS-TA9024; T1090): control check only

- **Prevent.** Is the API endpoint reachable from anywhere: EKS `aws eks describe-cluster --name <c> --query cluster.resourcesVpcConfig` (public access and CIDRs); AKS `az aks show --query apiServerAccessProfile`; GKE `gcloud container clusters describe <c> --format='yaml(masterAuthorizedNetworksConfig,privateClusterConfig)'`; self-managed firewall or load balancer rules. Bindings to `system:anonymous`/`system:unauthenticated` (`references/control-inventory.md` 1c).
- **Detect.** Audit records carry `sourceIPs` and `userAgent` (`ka.sourceips`, `ka.useragent` in the Falco plugin): check a rule or SIEM query uses them against an allowlist or reputation feed, and whether a front load balancer hides the client address.
- **Proof.** None. Never change your own source address or user agent to test it (`rules/core.md` §1); the config reads are the evidence.

### Weaken the controls (Defense Impairment: Disable or Modify Tools T1685)

All are control checks; run the `can-i` for each object class **per non-admin identity**.

- **Audit and sensors.** Audit flags and policy live on the control-plane node or in the cloud logging setting (EKS `UpdateClusterConfig`, AKS diagnostic settings, GKE Data Access config): cloud IAM question, route to the cloud skills. In-cluster: `can-i delete|patch|update` on the sensor DaemonSet, its ConfigMaps (`falco.yaml`, custom rules, exceptions) and the namespace that hosts them. Alert on any change there by a non-pipeline identity.
- **Admission.** `patch|update` on webhook configurations (flip `failurePolicy` to `Ignore`, widen `namespaceSelector`), on `ValidatingAdmissionPolicyBinding` (`validationActions` from `Deny` to `Warn`/`Audit`) and on policy-engine CRDs (Kyverno `ClusterPolicy` `exclude`, Gatekeeper `Constraint` `match`) → `references/policy-bypass.md`.
- **Pod Security labels.** `patch` on a Namespace can relabel `pod-security.kubernetes.io/enforce` to a weaker level, and NetworkPolicy-relevant labels: `can-i patch namespaces`.
- **Proof.** In the **owned namespace only**: relabel its PSA `enforce` level one step down, rerun P2 as a dry run, restore the original label, read back. It proves the label edit is permitted and recorded, and that the downgrade defeats PSA there. Never touch another namespace's labels or any sensor object.

## Credential Access gaps

### Reading Secrets (MS-TA9025; T1552.007)

Token theft and secret reading techniques are in `references/rbac-privesc.md` and `references/node-escape-postex.md`; this is the control view.

- **Prevent.** RBAC alone: admission cannot block reads. `list` and `watch` return the values exactly as `get` does: `can-i get|list|watch secrets -n <ns>` and `--all-namespaces` per identity. At-rest: `--encryption-provider-config` set, and any key embedded inline rather than in a KMS.
- **Detect.** Audit `secrets` at `Metadata`. Managed logs may not contain reads at all: AKS `kube-audit-admin` excludes get/list, GKE Data Access logs are off by default (`references/control-inventory.md` 1e). The Falco `K8s Secret Get Successfully` rule is `ka.verb=get` and a 2xx response: **`list` and `watch` do not match** it.
- **Proof.** Owned namespace: a fixture Secret `mx-<id>-secret` with a dummy value; `get` it by name, and `list` it with `--field-selector metadata.name=mx-<id>-secret` (keeps the response to your object). Compare which of the two reads left a record and an alert. Delete by name.

### Credentials in configuration (MS "Application credentials in configuration files"; T1552.001)

A literal credential in a pod spec is readable with `get pods`, a weaker verb than `get secrets`. Names only, never values:

```bash
kubectl get pods -A -o json | jq -r '.items[] | .metadata.namespace as $n | .metadata.name as $p | (.spec.containers[]?.env[]? | select(.value != null and (.name | test("(?i)pass|secret|token|key"))) | "\($n)/\($p) env \(.name)")'
kubectl get cm -A -o json | jq -r '.items[] | .metadata.namespace as $n | .metadata.name as $c | ((.data // {}) | keys[] | select(test("(?i)pass|secret|token|key|cred")) | "\($n)/\($c) \(.)")'
```

- **Detect.** Falco `Create/Modify Configmap With Private Credentials` (`k8saudit`). External secret stores and CSI drivers move the value out of the spec.
- **Proof.** None needed: the inventory is read-only and complete.

### Node and pod cloud identity (MS-TA9026 mount service principal; managed identity credentials; Instance Metadata API)

- **Prevent.** Can an ordinary pod reach the metadata endpoint (NetworkPolicy egress, IMDS hop limit and token requirement, a node-local metadata proxy)? Can a pod mount node credential files (P3 with `/etc/kubernetes`; MS-M9013)? Cloud mechanics → `skill_ref('cloud-aws-methodology', 'containers-eks')`, `skill_ref('cloud-azure-methodology', 'compute-containers')`, `skill_ref('cloud-gcp-methodology', 'compute-gke-cloudshell')`.
- **Detect.** Falco `Contact cloud metadata service from container` and `Contact EC2 Instance Metadata Service From Container` (both **incubating**): load them.
- **Proof.** From the inert pod, one request to the endpoint **root** (`http://169.254.169.254/`, 2 s timeout) answers reachability and fires the rule. Reading any credential path (`…/iam/security-credentials/`, the Azure `…/identity/oauth2/token`, the GCE `…/service-accounts/` paths) recovers a credential: hand that to the cloud skill under its own gate.

## Next steps

- Method, probes, verdict vocabulary, fixture protocol → `references/control-inventory.md`, `references/control-probes-proof.md`
- Attack-side tradecraft for the same primitives (token theft, kubelet) → `references/rbac-privesc.md`, `references/exposure-in-pod.md`, `references/node-escape-postex.md`
- Policy-engine and webhook bypass review → `references/policy-bypass.md`
- Turning a `logged-not-detected` row into a rule with fixtures → `skill_load('detection-engineering')`
- Collection and Impact control checks → `references/matrix-collection-impact.md`
- Persistence control checks → `references/matrix-persistence-workloads.md`, `references/matrix-persistence-identity.md`
