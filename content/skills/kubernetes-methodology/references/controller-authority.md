# Controllers That Act for a Tenant

Scope/ROE and severity caveats: see `kubernetes-methodology`. A policy engine, operator or ingress controller holds wider RBAC than the people who write the objects it reads. RBAC and admission judge the object the tenant creates, not what the controller then does with it, so the limit is whatever the controller itself checks. Signal: you may `create`/`patch` a namespaced object that such a controller watches. Start read-only: the controller's ServiceAccount and its bindings, the CRDs, its webhooks. Creating a probe object is the `state-change` item: register it (`record_fixture`), remove it (`record_cleanup`).

```bash
kubectl get crd -o name; kubectl auth can-i --list -n <own-ns>
kubectl get clusterrolebindings -o json | jq -r '.items[] | .roleRef.name as $r | .subjects[]? | select(.kind=="ServiceAccount") | "\(.namespace)/\(.name) \($r)"'
```

## A namespace clamp on a path the controller requests

**Assumption:** the path the clamp checked is the path the API server serves. A namespaced Kyverno `Policy` may name an `apiCall` path, which the engine requests with its own account. A clamp that decodes and cleans the path for the check but sends the raw one can be split from the server: an undecodable escape makes the check fall back to the raw string, where `%2e%2e` is no dot segment, while the server decodes it.

**Test:** `create` on `policies.kyverno.io` in your namespace, and a canary ConfigMap the operator puts in a second one. A `Policy` matching only ConfigMaps named `probe-trigger`, with `context: [{name: r, apiCall: {urlPath: "/api/v1/namespaces/<own-ns>/%2e%2e/<canary-ns>/configmaps/<canary>?a=%"}}]`, `validate.failureAction: Enforce`, `message: "{{ r.data.marker }}"` and `deny: {}`. Trigger: `kubectl create configmap probe-trigger -n <own-ns> --dry-run=server`.

**Proof:** the denial prints the canary's marker, and `kubectl auth can-i get configmaps -n <canary-ns>` says no.

**Not it:** the engine's account cannot read there either; the request is refused by the clamp.

**Siblings:** the same call with a POST method writes (report it, do not run it); a name or group spliced unvalidated into a request path.

## A custom resource that carries a pod

**Assumption:** what admission and RBAC refuse you on a Pod they also refuse through an operator. You create a custom resource; the operator creates the pod, with its own account, from fields nobody checked: an embedded pod spec, a patch applied over an approved template, a ServiceAccount name.

**Signal:** a CRD schema naming `podSpec`, `podSpecPatch`, `securityContext`, `serviceAccountName` or `hostPath`, or a "strict" mode that allow-lists some template fields.

**Test:** `kubectl get crd <name> -o yaml | grep -nE 'podSpec|securityContext|serviceAccountName|hostPath'`, then in your own namespace create one object naming a second, powerless ServiceAccount of yours, or one harmless field a direct pod create is refused. A server dry-run of the custom resource proves nothing: the operator never sees it.

**Proof:** `kubectl get pod <spawned> -o yaml` shows the account or field you were refused.

**Not it:** you may set that field on a Pod directly; admission judges the spawned pod too and refuses it (`kubectl get events`).

**Siblings:** a GitOps server's diff or preview, computed with its own account, returning Secret values to a read-only user; a store reference that syncs another team's secret (`references/policy-bypass.md`, External Secrets).

## A marker only the controller is meant to write

**Assumption:** internal annotations and labels come from the controller. Validation names the ones its authors remembered, and the reader trusts all of them. In Istio, a hand-written `Gateway` carrying the Gateway API controller's `internal.istio.io/*` annotations is treated as a managed gateway and merged onto another namespace's proxy despite strict merging.

**Signal:** `internal.`-prefixed annotations on stored objects; `create` on `gateways.networking.istio.io` beside a managed gateway in another namespace that selects the same workload.

**Test:** `kubectl get gateways.networking.istio.io -A -o json | grep -F internal.istio.io/`, then submit your own Gateway with `internal.istio.io/gateway-semantics: gateway` using `--dry-run=server`: acceptance shows validation lets the marker through and stores nothing.

**Proof:** in a lab or with approval, the victim proxy's listener list shows your port or host, with no `ReferenceGrant`.

**Not it:** the refusal `annotation found, this may not be set by users`; a dry run accepted because Istio's validating webhook is absent (`internal.istio.io/parents`, refused on every version, is the control); `PILOT_SCOPE_GATEWAY_TO_NAMESPACE=true`.

**Siblings:** any controller that keys behaviour on a label a tenant may set; a node driver that trusts option keys (`references/node-escape-postex.md`).

## Tenant text rendered into the controller's configuration

**Assumption:** an annotation value is data. An ingress controller pastes it into its own proxy configuration and runs that configuration with cluster-wide Secret read. Older `ingress-nginx` builds also test it inside their validating webhook, which the pod network often reaches without credentials.

**Signal:** `create`/`patch` on Ingresses; annotations taking a URL, a certificate name, a mirror target or a secret path. The community `ingress-nginx` project is retired: after March 2026 it ships no release or security fix, so its presence is itself a finding and a flaw found later stays open.

**Test:** read-only first: `kubectl get pods -A -l app.kubernetes.io/name=ingress-nginx -o yaml | grep image:`, `kubectl get validatingwebhookconfigurations -o yaml`. Below 1.11.5, or 1.12.0, the webhook runs the proxy's own test on the rendered configuration; the fixed builds and all later ones have that step disabled. On an older build, under the `noise` gate, submit in your namespace with `--dry-run=server` an Ingress whose annotation value ends the directive (`;`, a newline) and adds a marker word.

Never create that Ingress for real on a shared controller: a configuration it cannot load may stop everyone's updates.

**Proof:** the admission error comes from the proxy's own configuration test and names your marker as a directive.

**Not it:** the value is refused by annotation validation. An accepted dry run proves nothing either way: there may be no webhook, or a build that does not test the configuration. Then the build goes to the `cve` lookup and the proof to a lab controller of the same version.

**Siblings:** snippet and rewrite annotations or CRD fields of other controllers; tenant patches to a gateway's deployment.

## Next steps

- Kyverno/Gatekeeper exclusions and webhook selectors → `references/policy-bypass.md`
- A spawned privileged pod or a controller token → `references/node-escape-postex.md`, `references/rbac-privesc.md`
