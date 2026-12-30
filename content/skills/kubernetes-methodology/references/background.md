
# Kubernetes Background — Architecture and RBAC Model

Scope/ROE and severity caveats: see `kubernetes-methodology`. Background only: no testing steps. Consult it when a control-plane component, an object kind, an RBAC verb or the additive-grant model decides what a held credential can reach.

## Kubernetes Architecture Basics

**Control plane**: the **API server** is the single HTTP entry point; the **scheduler** assigns Pods to nodes (doesn't start them); **kube-controller-manager** runs reconciliation loops; **etcd** is the key-value store backing all cluster state, including Secrets — **plaintext** at rest unless an `EncryptionConfiguration` (`--encryption-provider-config`) is configured; confirm this before assuming etcd access alone doesn't expose credentials. A **cloud-controller-manager** integrates cloud-provider behavior (load balancers, node lifecycle) on managed offerings. HA clusters run multiple API-server replicas behind a load balancer sharing one etcd cluster.

**Node components**: the **kubelet** is the per-node agent that starts/stops containers and exposes its own separate HTTPS API (auth model detailed in `references/exposure-in-pod.md`); **kube-proxy** implements Service networking.

**Core objects**: a **Pod** wraps one or more containers sharing network and storage. A **Service** is a stable virtual IP/DNS name fronting Pods via label selectors (`kubectl get endpoints`/`endpointslices` shows the backends). A **Namespace** scopes names — namespaces cannot nest; cluster-scoped resources (Nodes, PersistentVolumes) aren't namespaced. Defaults: `default`, `kube-system` (control-plane and add-ons — highest-value namespace), `kube-public`, `kube-node-lease`. `kubectl api-resources --namespaced=true/false` lists which kinds fall where. **Volumes** persist storage beyond a Pod's lifecycle; the **image volume** type (OCI image mounted read-only via `volumes[].image.reference`) — during build/supply-chain review, check it's digest-pinned and where its registry credentials come from. **ConfigMaps** hold non-sensitive config; **Secrets** hold sensitive data, but the `data` field is only base64-encoded, not encrypted — encoding is the only thing distinguishing a Secret from a ConfigMap at rest without `EncryptionConfiguration`.

**PKI**: a cluster-wide CA anchors API server, kubelet, and scheduler certificates; etcd runs its own server certificate.

## RBAC Overview

Three object kinds: a **Role** (namespace-scoped) or **ClusterRole** (cluster-scoped — the only kind that can grant access to cluster-scoped resources like Nodes, non-resource URLs like `/healthz`, or a resource across *every* namespace at once) defines *what* — `apiGroups`/`resources`/`verbs` rules. A **Subject** (User, Group, or ServiceAccount) is *who*. A **RoleBinding** or **ClusterRoleBinding** connects the two. Access is purely **additive** — no explicit-deny in RBAC itself (only `system:masters` group membership bypasses RBAC entirely, plus any admission-control layer per `references/policy-bypass.md`) — so the default posture is deny and every RoleBinding found is a grant, never a restriction.

HTTP verbs map to RBAC verbs: `POST`→`create`, `GET`/`HEAD`→`get`(single)/`list`(collection)/`watch`(stream), `PUT`→`update`, `PATCH`→`patch` (a **separate** verb from `update`), `DELETE`→`delete`/`deletecollection`. Specialized verbs beyond CRUD: `impersonate` (act as another identity), `bind`/`escalate` on `roles`/`clusterroles` (`escalate` is the one exception to RBAC's self-privesc guard). Kubernetes v1.36+ adds a **constrained impersonation** verb family (`impersonate:user-info`, `impersonate:serviceaccount`, `impersonate:arbitrary-node`, `impersonate:associated-node`, `impersonate-on:<mode>:<verb>`) — check for it: a broad `impersonate` grant and a narrow `impersonate:*` grant look similar on a cursory RBAC read but differ in blast radius. RBAC resource names in policy rules follow the plural URL form, not the YAML `kind` field (`pods`, `pods/log`, `pods/exec`, `serviceaccounts/token`); permission on a resource does **not** imply permission on its subresources. `--authorization-mode` (or `--authorization-config`, supporting chained ordered webhook authorizers with `failurePolicy`/CEL `matchConditions`) controls whether RBAC is even the deciding authorizer — confirm before assuming an RBAC read is complete.

## Next steps

- Enumeration commands, kubelet auth/authz, infrastructure-port exposure → `references/exposure-in-pod.md`
- The RBAC privilege-escalation catalog → `references/rbac-privesc.md`
- Admission control layered over RBAC → `references/policy-bypass.md`
