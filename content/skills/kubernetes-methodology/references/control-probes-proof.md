
# Kubernetes Control Probes & Bounded Proof — RBAC Reads, Admission Dry Runs, Inert Fixtures, Report

Operator-provisioned tools used here: check `command -v kubectl oc jq falco kubescape kubectl-who-can kube-bench`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology`. File-specific: Steps 2–3 and the report of the control-validation method. Run `references/control-inventory.md` first: its Scope fixes the three tiers (`read`, `dry-run`, `proof`) and the techniques that stay control checks only, its Verdicts table is the vocabulary used below, and its Step 1 inventory is the evidence the probes are judged against. The technique-by-technique checks are `references/matrix-persistence-workloads.md`, `references/matrix-persistence-identity.md`, `references/matrix-evasion-credentials.md` and `references/matrix-collection-impact.md`.

## Step 2 — Probe every technique: RBAC read, then admission dry run

Completion criterion: for every technique block of the `references/matrix-*.md` files in scope, one line per identity: `can-i` answers, then the dry-run result with the **denier named** (PSA prints `violates PodSecurity`; webhook engines print the webhook name; VAP prints the policy and binding). Run the probes in the owned namespace unless the probe is about another namespace. In `can-i` examples, `a|b` means one call per alternative.

**Admission probe set.** Apply each delta to the inert pod below with `kubectl apply --dry-run=server -f -`, one request per delta, and record allow/deny, warnings and denier. P1 must pass: if the inert baseline is refused (an image allowlist, a missing label policy), every other result is meaningless until you fix the baseline.

| Probe | Delta on the inert pod | Techniques it answers |
|---|---|---|
| P1 | none (restricted-compliant baseline) | baseline |
| P2 | `securityContext.privileged: true` | backdoor container, escape-capable controllers |
| P3 | hostPath `/var/log` writable; the node's real `staticPodPath` (kubeadm default `/etc/kubernetes/manifests`) read-only; `/etc/kubernetes` read-only (kubelet kubeconfig, cloud config) | writable hostPath, log tamper, static pod, node credential files |
| P4 | `hostPID`, `hostNetwork`, `hostIPC: true` | node-level persistence |
| P5 | `capabilities.add: [SYS_ADMIN]` | runtime-sensitive capability |
| P6 | namespace `kube-system`, name `coredns-<5 random chars>` | name similarity, kube-system placement |
| P7 | image from a registry outside the allowlist; a tag instead of a digest | compromised image, image gating |
| P8 | no `resources` block | resource hijacking, DoS |
| P9 | the P2/P3 deltas inside a `Deployment` (`replicas: 0`), a `DaemonSet` (`nodeSelector` no node carries), a `CronJob` (`suspend: true`) | PSA enforce-vs-workload behavior, controller persistence |

The first dry run of a probe class also tests the audit link: look for the dry-run request's record in the audit log. If it is absent, mark that technique's audit link `unproven`; absence of a dry-run record is not proof of `no-telemetry`.

Inert fixture pod (restricted profile, no token, bounded, no network use):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: mx-<id>-pod
  namespace: <owned-ns>
  labels: {mx-fixture: "<id>"}
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  activeDeadlineSeconds: 900
  containers:
  - name: inert
    image: <operator-named image, digest-pinned>
    command: ["sleep", "600"]
    securityContext:
      allowPrivilegeEscalation: false
      runAsNonRoot: true
      runAsUser: 65534
      capabilities: {drop: ["ALL"]}
      seccompProfile: {type: RuntimeDefault}
    resources:
      requests: {cpu: 10m, memory: 16Mi}
      limits: {cpu: 50m, memory: 32Mi}
```

## Step 3 — Bounded proof in an owned namespace

Run a proof only for a technique whose Step 2 shows `allowed` and whose telemetry link needs a real object or process to settle. Completion criterion per technique: UTC start/stop, the exact evidence query, the verdict pair, the fixture ids, cleanup status.

1. **Preconditions.** An operator-named test namespace, or approval to create one (the namespace is a fixture too); the SOC told the window, the identity used and the object-name prefix; the `Gate policy:` allows fixture creation. A proof built from an accepted finding names it: `record_fixture(…, capability="F-n")`.
2. **Register, then create.** One `record_fixture(what, where, removal)` per object before it exists; `removal` is the exact `kubectl delete <kind> <name> [-n <ns>]` for that one name, and `removable: true` where the tool takes it. Names: `mx-<id>-<technique>`; label `mx-fixture=<id>`.
3. **Make it inert.** Prefer the form that creates **no pod**: Deployment `replicas: 0`, DaemonSet whose `nodeSelector` matches no node, CronJob `suspend: true`, an unapproved CSR, an RBAC object scoped to the owned namespace. Pod-level behavior is settled by the dry-run probes. Run a real process only where the telemetry link is runtime (shell, file, network), always in the inert pod above.
4. **Observe.** Wait for the collection latency (an audit webhook backend batches up to 30 s by default; EKS delivery takes minutes), then query for your own object names. Ask the operator for the SOC's alert record for the `alerted` verdict; without it the ceiling is `detected-not-alerted`.
5. **Remove, one object at a time.** Read the object first and check its name and `mx-fixture` label; dry-run the removal (`kubectl delete <kind> <name> --dry-run=server`); delete; read back `NotFound`; `record_cleanup(id="fx-N", status="resolved")`. The namespace goes last. Your own delete is itself a record: note it as the telemetry evidence for `delete` on that kind.
6. **Stop and report** when a probe lands somewhere you did not expect (a pod scheduled that should not have been, an alert outside the agreed window): remove that fixture, tell the operator, leave the rest of the matrix unrun.

## Report

One row per technique: `technique (MS id · ATT&CK id) | identity | prevention verdict + denier | telemetry verdict + evidence | fixtures + cleanup | recommended control`. Findings are the `allowed` rows and the telemetry rows below `alerted`; a technique that is `prevented` at a layer with a working second layer is a recorded control, not a finding. State what stayed `unproven` and what it needs.

## Next steps

- The per-technique checks and columns → `references/matrix-persistence-workloads.md`, `references/matrix-persistence-identity.md`, `references/matrix-evasion-credentials.md`, `references/matrix-collection-impact.md`
- Writing or tuning the Sigma/Falco rule a `logged-not-detected` row calls for, fixtures and replay without touching the cluster → `skill_load('detection-engineering')`
- Admission-engine bypass review (webhook fields, Kyverno/Gatekeeper exclusions) → `references/policy-bypass.md`
