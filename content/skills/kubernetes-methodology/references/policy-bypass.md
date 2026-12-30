
# Containers Kubernetes Policy Bypass — Admission Control & Hardening Review

Scope/ROE and severity caveats: see `kubernetes-methodology`. Every engine here only governs
requests through the API server's admission chain. Static pods, direct kubelet/
runtime/etcd access are separate trust paths (`references/node-escape-postex.md`).
What an engine or operator does with its own account on a tenant's behalf
(Kyverno `apiCall`, pod specs in custom resources) → `references/controller-authority.md`.
Confirm findings against real traffic: a paper-bypassable policy can behave differently.

## ValidatingWebhookConfiguration — the shared mechanism

Kyverno, OPA Gatekeeper and most other engines are, underneath, a `ValidatingWebhookConfiguration` (often with a mutating one) the API server calls after authentication and authorization but before the object is persisted. Review the raw webhook config, not the engine's UI: dashboard summaries can hide gaps.

**Enumeration**:
```bash
kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations
kubectl get validatingwebhookconfiguration <name> -o yaml
kubectl get svc,deploy,pod -A | grep -i webhook
```

**Fields to review on every webhook found** — each is a potential
bypass on its own:
- **`rules`** — exact API groups/versions/resources/operations/scope
  covered. Missing coverage is common for workload-controller pod
  *templates* (a Deployment/DaemonSet spec isn't a `Pod` object at
  admission time), `pods/ephemeralcontainers`, `pods/exec`, custom
  resources, or a specific operation like `UPDATE`.
- **`namespaceSelector`** / **`objectSelector`** — namespaces or labels
  excluded from enforcement entirely. `objectSelector` in particular can
  let a user opt their *own* object out via a self-applied label.
- **`matchConditions`** (CEL) — conditions that skip a request class,
  intentionally or by mistake.
- **`failurePolicy`** — `Ignore` fails **open** (the request proceeds if
  the webhook errors or is unreachable); `Fail` fails closed. `Ignore`
  with a short `timeoutSeconds`, or a webhook Service with no healthy
  endpoints, is a standing bypass.
- **`clientConfig`** — an in-cluster Service or an external URL; review the
  backing workload and its ServiceAccount. Whoever sets or answers for the
  webhook can also steer the API server: it follows HTTP redirects, which upstream
  leaves unfixed,
  so it is a request from the control plane's network position. It is blind
  unless the API server logs response bodies (level 10).
- Write access to the webhook configuration objects themselves, or to the engine's CRDs (Kyverno `ClusterPolicy`/`Policy`, Gatekeeper `Constraint`/`ConstraintTemplate`), is the most direct bypass: `create`/`update`/`patch` there weakens or disables enforcement, or registers a mutating webhook that rewrites images, injects containers, mounts secrets or changes the ServiceAccount before validation runs.

**Worked bypass — immutable namespace-name label exclusion**:
```bash
kubectl get validatingwebhookconfiguration kyverno-resource-validating-webhook-cfg -o yaml
```
reveals a `namespaceSelector` excluding by the auto-populated,
**immutable** `kubernetes.io/metadata.name` label:
```yaml
namespaceSelector:
  matchExpressions:
    - {key: kubernetes.io/metadata.name, operator: NotIn, values: [default, TEST, YOYO, kube-system, MYAPP]}
```
Any namespace with one of those names is fully exempt. Check whether each exists: automation drift often leaves one undefined, and with `create` on namespaces (a `state-change`; delete it afterwards) you can create it and deploy there, unseen by this webhook.

**Native CEL admission policies.** `ValidatingAdmissionPolicy` and `MutatingAdmissionPolicy` (stable in v1.36) run in the API server, with no webhook. A policy with no matching `...Binding` enforces nothing; the binding's `validationActions` decides between `Deny` and only `Warn`/`Audit`; `failurePolicy: Ignore` fails open here too; and `paramKind`/`paramRef` can take a ConfigMap or CRD object as input, so write access to that object changes the policy without touching it.
```bash
kubectl get validatingadmissionpolicies,validatingadmissionpolicybindings
```

**Policies no API call can remove.** With manifest-based admission control (alpha in v1.36, behind a feature gate), the API server loads webhooks and CEL policies from a `staticManifestsDir` named in its `AdmissionConfiguration`. They are named `*.static.k8s.io`, may intercept writes to other webhook and policy objects, and change only with the file on the control-plane host. So a `create`/`delete` right on policy objects no longer proves a bypass: a server dry-run shows whether a static policy, named in the denial, refuses it.

**Controller admission webhooks.** An ingress controller registers its own validating webhook: check whether its Service is reachable from the pod network, and what its ServiceAccount may read. Identify the controller and image version (community `ingress-nginx` is distinct from other NGINX controllers) and check the build with the `cve` helper; IngressNightmare (CVE-2025-1974) is the version-gated anchor for reaching controller execution with no Kubernetes credentials. Annotation injection into its configuration, and the community project's retirement: `references/controller-authority.md`. A reachability probe against the controller is traffic to a cluster workload: record it as a gated proof on an operator-named cluster, not on production.

## Label-squatting

Selectors match labels, not identity. If an identity may create or patch a Namespace or Pod, every policy that scopes by label is attacker-shaped:

- **Namespace labels**: a `namespaceSelector`, an exclusion list or a Pod Security Admission `pod-security.kubernetes.io/enforce` label is satisfied by labelling your own namespace. Creating or relabelling one is a `state-change` gate; first read whether the label already exists on a namespace the identity can use.
- **Pod labels**: NetworkPolicy and engine rules that select peers or exemptions by pod label are evaded by setting it on your own pod; one that selects pods for enforcement is dodged by omitting it. RBAC does not constrain labels, and `resourceNames` is a name constraint only.

## Kyverno bypass

**Mechanism.** Kyverno defines policy via `ClusterPolicy` and namespaced `Policy` CRDs. A rule matches resources via `match.any[].resources.kinds`/`.namespaces` (matches by namespace *name*; use `namespaceSelector.matchLabels` if the intent was label-based scoping — mixing these up is a common scoping bug) and enforces via `validate.pattern`. Enforcement uses `validate.failureAction: Enforce`; a still-present `spec.validationFailureAction` field is a legacy-config signal.

**Enumerate active policies**:
```bash
kubectl get clusterpolicies
kubectl get policies -A
kubectl get clusterpolicy <name> -o yaml
```

**Check every rule's `exclude` block** for exempted users, groups and
ServiceAccounts (`exclude.any[].subjects[]`) and roles (`roles`,
`clusterRoles`). Under `exclude.any` the conditions are an **OR**: matching
any one exempts the request:
```yaml
exclude:
  any:
    - clusterRoles: [cluster-admin]
    - subjects:
        - {kind: User, name: "system:serviceaccount:AHAH:*"}
```
A wildcard service-account-name entry like `system:serviceaccount:AHAH:*` exempts *any* SA in that namespace — impersonating or creating a ServiceAccount there bypasses the whole rule. Test every named exclusion, especially a listed namespace or user that doesn't actually exist yet.

## OPA Gatekeeper bypass

**Mechanism.** A `ConstraintTemplate` holds the Rego logic; a `Constraint` binds it to concrete `match.kinds` and `parameters`.

**Enumerate via CLI**:
```bash
kubectl api-resources | grep gatekeeper
kubectl get constrainttemplates
kubectl get <constraint-kind>          # e.g. k8srequiredlabels, k8smandatoryannotations
```

**Enumerate via GUI, if deployed**: a read-only "Gatekeeper Policy Manager" web UI is sometimes installed alongside Gatekeeper — `kubectl get services -A | grep gatekeeper` finds it; its constraints view is faster than paging through YAML.

**Excluded namespaces.** A `Constraint`'s `match` can exempt namespaces. Inventory every Constraint's match and exemptions, then stage the actual step (an RBAC chain from `references/rbac-privesc.md`, for instance) from inside an exempt one. The raw-webhook checklist applies to `gatekeeper-validating-webhook-configuration` too.

## External Secrets Operator (ESO) secret theft

**Mechanism.** ESO syncs secret values from an external store (cloud KMS, vault, etc.) into native Kubernetes `Secret` objects, driven by a namespace-scoped `ExternalSecret` referencing a cluster-scoped `ClusterSecretStore`/`SecretStore` connection object. Assess per environment which namespaces the store allows to reference it.

**Prerequisites**: admin privileges on at least one namespace you
control, and read access to `ExternalSecret` objects elsewhere in the
cluster to find a target.

**Technique**:
```bash
kubectl get ClusterSecretStore
kubectl get externalsecret -A | grep <store-name>
kubectl get externalsecret <name> -n <namespace> -o yaml
```
Note the target's `spec.data[].remoteRef.key` (the provider-side secret
identifier) and `secretKey` (destination field name), then create your
own `ExternalSecret` in an attacker-controlled namespace, referencing
the same store and the same remote key:
```yaml
kind: ExternalSecret
metadata: {name: myexternalsecret, namespace: evilnamespace}
spec:
  data:
    - remoteRef: {key: SECRET_KEY}
      secretKey: SOME_PASSWORD
  secretStoreRef: {kind: ClusterSecretStore, name: mystore}
  target: {creationPolicy: Owner, name: leaked_secret}
```
If the store gates sync on namespace labels/annotations, create or patch your namespace to satisfy them first. Wait for the sync interval, then `kubectl get secret leaked_secret -o yaml` retrieves the value.

## SecurityContext / PodSecurityContext hardening review

**Precedence:** where a field is set at both levels, **the container's `securityContext` wins over the pod's**: a single container can silently override a safe pod-wide default.

`allowPrivilegeEscalation` is effectively `true` under `privileged` or `CAP_SYS_ADMIN`, whatever it says.
`runAsNonRoot` alone rests on the reading of the image's user, and containerd has got that wrong (a number too large for a UID, looked up as a name in the image's own `/etc/passwd`): read the running UID before calling it enforced. An explicit numeric `runAsUser` closes it.

**Review checklist** — `spec.securityContext` and that of every entry in `containers`, `initContainers` and `ephemeralContainers`:
- `privileged: true`, especially combined with `hostPID`/`hostIPC`/
  `hostNetwork`, a `hostPath` mount, or a mounted container-runtime
  socket — the highest-priority combination to flag.
- `hostUsers` absent or `true`: root and capabilities in the container are the
  host's. `false` confines them to a user namespace and changes which escapes
  apply (`skill_ref('containers-methodology', 'docker-fingerprint')`).
- Added capabilities beyond the runtime default, particularly
  `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`,
  `DAC_READ_SEARCH`, `DAC_OVERRIDE`.
- `allowPrivilegeEscalation` left unset or `true` on any container that
  executes attacker-influenceable input.
- `seccompProfile: Unconfined`, or no seccomp profile at all, on a
  sensitive workload.
- Writable root filesystem or broad writable volume mounts on a
  workload that processes untrusted input.
- Missing CPU/memory/ephemeral-storage resource requests/limits in a
  multi-tenant namespace (an availability boundary).

**Cluster-level enforcement**: Pod Security Admission namespace labels (`pod-security.kubernetes.io/enforce`) apply the `restricted` or `baseline` Pod Security Standard (PodSecurityPolicy is gone since v1.25). A namespace still allowed `privileged` workloads is the first place to look.

## Next steps

- What to do once a bypass/permissive `SecurityContext` gets you a privileged pod (RBAC abuse, pod-to-node escape) → `references/rbac-privesc.md`, `references/node-escape-postex.md`
- Generic container-runtime escape primitives a permissive `SecurityContext` makes reachable → `skill_ref('containers-methodology', 'docker-privileged-escape')`
