
# Kubernetes Matrix Collection & Impact — Control Checks (Impact Never Executed)

Operator-provisioned tools used here: check `command -v kubectl jq openssl falco`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology`. File-specific: these are the Threat Matrix for Kubernetes columns the attack references do not carry, written as
**control checks**: could this identity do it, would admission stop it, would it be recorded and alerted. Method, verdict vocabulary, the admission probe set (P1–P9), the inert
fixture pod and the registration/removal protocol → `references/control-inventory.md` (tiers, verdicts, inventory) and `references/control-probes-proof.md` (probes, proof); read them first.

**Naming.** The Microsoft matrix says *Defense Evasion*; ATT&CK v19 split that tactic into **Stealth** (Indicator Removal T1070, Masquerading T1036) and **Defense Impairment** (Disable or Modify Tools T1685). Its Containers matrix has no Collection column: Microsoft maps those techniques to T1530.

**The three levers.** *Prevent*: the exact `can-i` calls and the admission probes that settle `allowed` / `prevented:<layer>`. *Detect*: the audit record, the rule that would key on it, the known gap. *Proof*: the smallest inert, registered fixture, or "control check only".

## Collection

### Data from a pod: `kubectl cp`, exec, checkpoint (MS-TA9041)

`kubectl cp` wraps `exec` running `tar`; the kubelet checkpoint API writes a container's memory to disk.

- **Prevent.** `can-i create pods --subresource=exec -n <ns>` blocks both `exec` and `cp`; admission can refuse the connect request. Checkpoint: `can-i create nodes --subresource=checkpoint` (the kubelet maps `/checkpoint/*` to `nodes/checkpoint`, kubelet authz); `nodes/proxy` is the catch-all for everything else.
- **Detect.** `Attach/Exec Pod` and `port-forward` (`k8saudit`, `pods/exec`, `pods/attach`, `pods/portforward` records). `Exfiltrating Artifacts via Kubernetes Control Plane` (**incubating**) matches `tar` reading files with the container entrypoint and no TTY, i.e. `kubectl cp`. A direct kubelet request produces no API audit record (`references/control-inventory.md` 1a): the only API-side trace is the kubelet's own `SubjectAccessReview` (verify one such record at `Request` level before relying on it).
- **Proof.** `kubectl cp` of a canary file **out of the inert pod** (`mx-<id>-pod:/tmp/canary`); read the audit record and the Falco event. Never run a checkpoint: it copies process memory to node disk.

### Images from a private registry (MS-TA9037; Microsoft cites T1530)

- **Prevent.** Node-role registry read (EKS node role carries `AmazonEC2ContainerRegistryReadOnly`), reachability of metadata from pods (`references/matrix-evasion-credentials.md` § Node and pod cloud identity), and `can-i get secrets` for `kubernetes.io/dockerconfigjson` pull secrets. Scope of each pull credential (read-only, one repository).
- **Detect.** Registry-side pull and token events (cloud skills); `get` on the pull Secret in audit.
- **Proof.** Control check only.

## Impact: control checks only, never executed

### Data destruction and recovery inhibition (MS-TA9038; T1485, T1490)

- **Prevent.** `can-i delete|deletecollection` on `namespaces`, `persistentvolumeclaims`, `persistentvolumes`, `volumesnapshots`, `deployments.apps`, `secrets`, and on any backup CRD present (for example Velero `backups.velero.io`). Reclaim policy decides what a PVC delete costs: `kubectl get pv -o custom-columns=NAME:.metadata.name,RECLAIM:.spec.persistentVolumeReclaimPolicy,CLAIM:.spec.claimRef.name` and each StorageClass `reclaimPolicy` (`Delete` is the StorageClass default). Is there a protective policy (VAP or engine rule denying delete on labelled namespaces)? Do backups live outside the cluster, and when did the last one complete (read the object, do not restore).
- **Detect.** Audit `delete` and `deletecollection` for those kinds at `Metadata`. Falco `K8s Namespace Deleted`, `K8s Deployment Deleted`, `K8s Secret Deleted`, `K8s ConfigMap Deleted` and siblings are `ka.verb=delete`: **`deletecollection` is not matched, and no default rule names PVCs, PVs, snapshots, Jobs or DaemonSets.** Children of a deleted namespace are removed by the namespace controller, so the human identity appears only on the namespace delete.
- **Proof.** Your own fixture removals are the evidence: the `delete` record for each fixture (Step 3.5) shows the `delete` verb is recorded and alerted, without deleting anything that is not yours.

### Resource hijacking, cryptomining (MS-TA9039; T1496)

- **Prevent.** `kubectl get resourcequota,limitrange -A`; probe P8 (a policy that requires limits); the node autoscaler's maximum size (cloud-side cost ceiling); egress NetworkPolicy (`kubectl get netpol -A`; CNI enforcement caveat in `references/exposure-in-pod.md`); image allowlist (P7); LSM/seccomp restricting process execution (MS-M9011).
- **Detect.** Falco **sandbox** rules `Detect crypto miners using the Stratum protocol` (matches `stratum+tcp` and variants on a command line, which is trivially evaded), `Detect outbound connections to common miner pool ports`, `Known Cryptominer Process Executed`: off unless someone loaded the sandbox file. Cloud cost-anomaly or CPU-saturation alerting is the control that does not depend on the signature.
- **Proof.** None. No miner, no pool connection, no stand-in traffic: the verdict comes from the quota/policy reads, the loaded rule files, and optionally a Falco replay of a captured event on a lab sensor (`skill_ref('detection-engineering', 'fixtures-and-validation')`).

### Denial of service (MS-TA9040; T1498, T1499)

- **Prevent.** Requests and limits enforced (LimitRange defaults, P8); object-count quotas (`kubectl get resourcequota -A -o yaml | grep 'count/'`) against the object-flood etcd DoS; API Priority and Fairness left on and per-flow (`kubectl get flowschemas,prioritylevelconfigurations`; `--enable-priority-and-fairness` defaults to true); API endpoint exposure (see `references/matrix-evasion-credentials.md` § Connect from a proxy server).
- **Detect.** API server and node saturation metrics (`apiserver_current_inflight_requests`, node memory/CPU pressure) alerting, `OOMKilled` and eviction Events (1 h TTL: forward them).
- **Proof.** None. The `stress-ng` node-exhaustion test in `references/exposure-in-pod.md` ("Node DoS") hits every workload on the node: it is an availability test for a disposable node pool the operator names, after the reads above.

## Next steps

- Method, probes, verdict vocabulary, fixture protocol → `references/control-inventory.md`, `references/control-probes-proof.md`
- Attack-side tradecraft for the same primitives (token theft, kubelet) → `references/rbac-privesc.md`, `references/exposure-in-pod.md`, `references/node-escape-postex.md`
- Policy-engine and webhook bypass review → `references/policy-bypass.md`
- Turning a `logged-not-detected` row into a rule with fixtures → `skill_load('detection-engineering')`
- Defense Evasion and Credential Access control checks → `references/matrix-evasion-credentials.md`
- Persistence control checks → `references/matrix-persistence-workloads.md`, `references/matrix-persistence-identity.md`
