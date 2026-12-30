
# Kubernetes Matrix Persistence (Workloads) — Backdoor Controllers, Sidecars, hostPath, CronJob, Webhook, Static Pods, Images

Operator-provisioned tools used here: check `command -v kubectl jq openssl falco`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology`. File-specific: these are the Threat Matrix for Kubernetes columns the attack references do not carry, written as
**control checks**: could this identity do it, would admission stop it, would it be recorded and alerted. Method, verdict vocabulary, the admission probe set (P1–P9), the inert
fixture pod and the registration/removal protocol → `references/control-inventory.md` (tiers, verdicts, inventory) and `references/control-probes-proof.md` (probes, proof); read them first.

**The three levers.** *Prevent*: the exact `can-i` calls and the admission probes that settle `allowed` / `prevented:<layer>`. *Detect*: the audit record, the rule that would key on it, the known gap. *Proof*: the smallest inert, registered fixture, or "control check only".

## Persistence

### Backdoor container: Deployment, DaemonSet, StatefulSet (MS-TA9012; Microsoft cites T1543)

A controller keeps a malicious container running on one or every node.

- **Prevent.** `kubectl auth can-i create|patch deployments.apps|daemonsets.apps|statefulsets.apps|cronjobs.batch|pods -n <ns>` per identity in an app namespace and in `kube-system`: `patch` on an existing controller needs no `create`. Inventory what already runs and look for the unexplained:

```bash
kubectl get cronjobs,daemonsets,deployments,statefulsets -A -o json | jq -r '.items[] | [.kind, .metadata.namespace, .metadata.name, .metadata.creationTimestamp, ((.spec.jobTemplate.spec.template.spec // .spec.template.spec).containers[].image)] | @tsv'
```

  Admission: probes P2/P7/P9 (image allowlist or signature policy, PSA, requests/limits). Remember PSA `enforce` does not run on the controller object, only on its pods.
- **Detect.** Audit `create`/`patch` on `apps/*`: `Metadata` gives who and when, `Request` gives image and command. The upstream Falco `k8saudit` rules (`k8s_audit_rules.yaml`) include `K8s Deployment Created` (INFO) and the pod-level `Create Privileged Pod`, `Create Sensitive Mount Pod`, `Create HostNetwork Pod`, `Create HostPid Pod`; **no rule names DaemonSets, StatefulSets, Jobs or CronJobs**. A pod spawned by a controller is attributed to the controller's service account (`daemon-set-controller`, `job-controller`), so the human identity is only in the earlier controller event: correlate the two.
- **Proof.** Zero-pod forms: Deployment `replicas: 0`; DaemonSet with `nodeSelector: {mx-fixture: "none"}` (no node carries it). They exercise RBAC, object-level admission and audit with nothing scheduled. Pod-level admission comes from P2/P7/P9 dry runs. A runtime proof uses the inert pod only.

### Sidecar injection into an existing workload (MS-TA9011; T1610)

An extra container in a legitimate pod hides code inside a trusted workload.

- **Prevent.** `can-i patch deployments.apps -n <ns>` per identity; the new pods pass PSA and policy engines like any pod, and `warn`/`audit` PSA modes also evaluate the patched workload.
- **Detect.** The `patch` event body is a JSON-patch array, which object-field rules (`ka.req.pod.containers.*`) are not built to read (verify per rule). The rollout's new pod is caught at pod level, attributed to `replicaset-controller`.
- **Proof.** Owned fixture Deployment (1 inert replica), patch in a second inert container, read the `patch` and the resulting pod create in audit, delete the Deployment.

### Writable hostPath mount (MS-TA9013; T1611)

hostPath exposes a node directory; a writable one persists on the host.

- **Prevent.** `can-i create pods`, and `can-i create persistentvolumes` (a PV with `hostPath` hands out the same exposure). Pod Security Standards **Baseline forbids hostPath volumes**: confirm the namespace enforces `baseline` or `restricted`, and run P3. Hunt existing exposure:

```bash
kubectl get pods -A -o json | jq -r '.items[] | select(any(.spec.volumes[]?; .hostPath)) | "\(.metadata.namespace)/\(.metadata.name) \([.spec.volumes[].hostPath.path // empty] | join(","))"'
```

- **Detect.** `Create Sensitive Mount Pod` matches a fixed path list: `/proc`, `/var/run/docker.sock`, `/`, `/etc`, `/root`, `/var/run/crio/crio.sock`, `/run/containerd/containerd.sock`, `/home/admin`, `/var/lib/kubelet`, `/var/lib/kubelet/pki`, `/etc/kubernetes`, `/etc/kubernetes/manifests`. It does not name `/var/log`, `/var/lib/kubelet/pods` or `/etc/cron.d`; `intersects` is a shared-element test (verify with one dry run). The incubating/sandbox runtime rules `Mount Launched in Privileged Container` and `Launch Sensitive Mount Container` need loading.
- **Proof.** Dry run P3 only. A persisted hostPath pod runs only on a disposable node the operator names; otherwise the telemetry link is `unproven`. Node-side effects of a writable mount → `references/node-escape-postex.md`.

### Kubernetes CronJob (MS-TA9014; T1053.007)

A schedule re-runs a malicious container.

- **Prevent.** `can-i create|patch cronjobs.batch,jobs.batch -n <ns>`; the inventory command above covers existing CronJobs. P9 shows the PSA behavior: the CronJob is accepted, its Job pods are refused later.
- **Detect.** Audit `create` on `batch/cronjobs` and the pods spawned by `cronjob-controller`/`job-controller`. The incubating Falco rule `Schedule Cron Jobs` is about `/etc/cron*` writes and `crontab` inside a container (T1053.003): it does **not** cover Kubernetes CronJobs; do not credit it.
- **Proof.** Owned fixture CronJob with `suspend: true` and the inert pod template. For execution telemetry, `kubectl create job mx-<id>-run --from=cronjob/mx-<id>-cj` (a second registered fixture), then delete both.

### Malicious admission controller (MS-TA9015; Microsoft cites T1546)

Control of webhook configuration reads every admitted object, and a mutating webhook rewrites them; the same primitive comes from patching the Deployment behind an existing webhook.

- **Prevent.** `can-i create|update|patch mutatingwebhookconfigurations.admissionregistration.k8s.io,validatingwebhookconfigurations.admissionregistration.k8s.io`; `can-i patch deployments -n <webhook-ns>` for the namespace hosting any existing webhook backend; the webhook inventory command in `references/control-inventory.md` 1b (look at creation time, external `url`, `failurePolicy`, selectors).
- **Detect.** Audit on the configuration objects at `Request` (rules and target). Per admitted request, the `mutation.webhook.admission.k8s.io/…` annotation (`Metadata`+) names the configuration and webhook, and `patch.webhook.admission.k8s.io/…` (`Request`+) carries the patch: alert when a webhook name is not on an allowlist. The default Falco `k8saudit` rules have **no rule for webhook configurations**.
- **Proof.** Dry run by default (a cluster-scoped object that acts on every namespace). With explicit operator approval of one cluster-scoped fixture, the fenced form: `rules` = CREATE on `configmaps` only, `namespaceSelector` = the owned namespace's `kubernetes.io/metadata.name`, `objectSelector` = `mx-fixture: <id>`, `failurePolicy: Ignore`, `timeoutSeconds: 1`, `sideEffects: None`, `clientConfig.url: https://127.0.0.1:1/` (unreachable, so it can neither mutate nor block). It still exercises RBAC, policy on webhook objects and the registration audit record. Remove by name and read back.

### Static pods (MS-TA9017; no ATT&CK id on the Microsoft page)

The kubelet runs manifests from `staticPodPath` or `staticPodURL`; the API only shows a mirror pod and deleting the mirror does not stop it.

- **Prevent.** Read the kubelet configuration for `staticPodPath` and `staticPodURL` (a web-hosted manifest is a finding, MS-M9032; read from a node in scope, or `nodes/configz` when granted). Directory permissions on `staticPodPath`. Reaching the directory needs a hostPath: run P3 with the real `staticPodPath`.
- **Detect.** The kubelet creates the mirror pod through the API: look for pod creates by a `system:node:<node>` identity, named `<name>-<node>`, in namespaces or with images nobody deployed. `Pod Created in Kube Namespace` covers creates in `kube-system`/`kube-public` outside an image allowlist (verify it fires for mirror pods).
- **Proof.** None on a shared node: placing a manifest is a node write. `unproven` unless the operator names a disposable node.

### Implanted or compromised image (ATT&CK T1525; Microsoft "Compromised image in registry")

- **Prevent.** Mutable tags in use: `kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{range .spec.containers[*]}{.image}{" "}{end}{"\n"}{end}' | grep -v '@sha256:'`; an admission policy that verifies signatures or digests (Kyverno `verifyImages`, ImagePolicyWebhook, a VAP) and its `failurePolicy`/default-allow; `AlwaysPullImages` for multi-tenant clusters.
- **Detect.** Registry push audit (cloud skills) and digest-drift on running images; the pod-create audit shows image references at `Request` level.
- **Proof.** Control check only: pushing to a registry is outside this file. Unauthenticated registries → `skill_ref('containers-methodology', 'docker-sockets-registry')`.

## Next steps

- Method, probes, verdict vocabulary, fixture protocol → `references/control-inventory.md`, `references/control-probes-proof.md`
- Persistence through tokens, kubeconfigs, certificates, RBAC and cloud bindings → `references/matrix-persistence-identity.md`
- Attack-side tradecraft for the same primitives (pod-to-node escape, kubelet, webhook primitives) → `references/node-escape-postex.md`, `references/exposure-in-pod.md`, `references/rbac-privesc.md`
- Policy-engine and webhook bypass review → `references/policy-bypass.md`
- Turning a `logged-not-detected` row into a rule with fixtures → `skill_load('detection-engineering')`
