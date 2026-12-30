
# Kubernetes Pod-to-Node Escape & Node/Cluster Post-Exploitation

Operator-provisioned tools used here: check `command -v kubectl etcdutl etcdctl`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology`. Assumes a pod you can create or a shell in a privileged pod, or node-level access from one. A confirmed node or cluster escalation is host-/cluster-wide severity. Run the isolation fingerprint (`skill_ref('containers-methodology', 'docker-fingerprint')` Step 0) before committing to an escape primitive.

## Scope

- **Pod-to-node escape** — privileged+hostPID nsenter, writable-hostPath SUID planting, super-privileged-pod patterns, writable-`/var/log` Kubelet-logs symlink trick.
- **Node / cluster post-ex** — harvest every pod's mounted SA token from a compromised node, steal etcd (raw-strings or snapshot-restore), pivot to the underlying cloud provider's IAM.

## Pod-to-node escape techniques

- **`privileged` + `hostPID` + `nsenter`** is the cleanest: with both
  set, `nsenter --target 1 --mount --uts --ipc --net --pid -- bash`
  drops straight into the host's namespaces from PID 1's perspective.
  Full `privileged` isn't always required — specific added
  capabilities plus an AppArmor/seccomp bypass can sometimes substitute.
- **Writable hostPath/bind-mount SUID planting** needs only a writable
  host mount (not `nosuid`) plus some way to trigger execution on the
  host side: `cp /bin/bash "$MOUNT/suidbash"; chmod 6777
  "$MOUNT/suidbash"`, then trigger it from the host (or wait for
  something else on the host to execute a path you've overwritten). The
  same idea generalizes to dropping an SSH key into a mounted
  `/root/.ssh` or a unit file into a mounted `/etc`.
- **The full super-privileged-pod pattern** — `privileged: true`,
  `runAsUser: 0`, `hostIPC`/`hostNetwork`/`hostPID: true`, plus a
  `hostPath` mount of `/` — combines several of the above into one pod
  spec, and is what `create`-on-pods RBAC access typically gets deployed
  as. A one-liner variant: `kubectl run r00t --restart=Never -ti --rm
  --image lol --overrides '{"spec":{"hostPID":true,...}}' -- chroot
  /proc/1/root`.
- **Static/mirrored pods** are managed by the kubelet directly, not
  through the API server, so they **cannot** reference a ServiceAccount,
  ConfigMap, or Secret — not a privilege-escalation vector on their own,
  but useful for placing a pod (with an API-visible mirror) into a
  sensitive namespace like `kube-system` without going through normal
  admission at all. Requires kubelet's `--pod-manifest-path`/
  `staticPodPath` (drop a manifest there directly) or, stealthier, a
  configured `staticPodURL` the kubelet fetches remotely.

## A node driver that trusts the pod's options

**Assumption:** the option keys a volume or device driver reserves for the kubelet can only come from the kubelet, and the values are well-formed. The driver runs as host root at mount time and reads a map the pod spec also writes. Calico has shipped such a FlexVolume driver, `nodeagent~uds/uds`, through the Tigera Operator and through its older manifests: it folds the case of keys, so a differently-cased reserved key from the pod is accepted, and it builds host paths from the pod UID it is given.

**Signal:** `create` on pods in a namespace that does not enforce Pod Security `restricted`; third-party drivers under the kubelet's plugin directory.

**Test:** read-only first. On a node you hold, list the plugin directory: `/usr/libexec/kubernetes/kubelet-plugins/volume/exec/` by default, `/home/kubernetes/flexvolume/`, `/etc/kubernetes/volumeplugins/` or `/etc/kubernetes/kubelet-plugins/volume/exec/` on some managed clusters and OpenShift. Otherwise `kubectl get installation default -o jsonpath='{.spec.flexVolumePath}'` (`None` is off), or `kubectl get ds -A -o yaml | grep -A12 'name: flexvol-driver'`: read what that init container runs, since newer manifests use the same name to remove the driver. The escape itself is a pod whose `flexVolume.options` carry the case-variant key with `../` in the UID, aimed at an empty canary directory: owned lab, or an approved `state-change` on a named node.

**Proof:** the canary directory's content appears in the pod, or a file the pod writes appears outside the kubelet's directory.

**Not it:** a Calico manifest whose `flexvol-driver` container removes the driver; `flexVolumePath: None` with nothing left on the node; a namespace under `restricted`, which refuses the volume type; a patched driver.

**Siblings:** CSI and device plugins that take `volumeAttributes` or annotations from the tenant and pass them to a host command.

## Node & cluster post-exploitation

Once code is running on the node itself (not just inside a container):

- **Harvest every other pod's mounted token.** Every pod's projected SA
  token lives under a predictable `tmpfs` path on the node — a loop over
  `mount | grep '.../namespace'`-style paths reading the adjacent
  `/token` file dumps every mounted ServiceAccount token on that node in
  one pass. [can-they.sh](https://github.com/BishopFox/badPods)
  and [Peirates](https://github.com/inguardians/peirates) automate
  this plus the permission check on each harvested token. A **privileged
  DaemonSet** makes this deterministic instead of opportunistic — its SA
  token is guaranteed present on every node.
- **Kubelet config and image-pull credentials.** Kubelet config/
  kubeconfig paths (`/var/lib/kubelet/kubeconfig`,
  `/etc/kubernetes/admin.conf`, `$HOME/.kube/config`) frequently carry
  more privilege than the workload identity that got you there;
  `crictl images` plus any `imagePullSecrets` or credential-provider
  config on the node can also yield reusable registry credentials.
- **Steal etcd** (needs a control-plane node — `kubectl get nodes` to
  find one; most managed clusters block pods from
  scheduling there at all). Two extraction methods once you're on the
  right host: raw `strings /var/lib/etcd/member/snap/db | grep
  eyJhbGciOiJ` to pull JWTs directly out of the on-disk database, or the
  cleaner `etcdutl snapshot restore` into a scratch directory, start a
  local etcd against it, and `etcdctl get "" --prefix --keys-only | grep
  secret` to enumerate every stored Secret at rest.
- **Pivot to cloud.** A node's own metadata-endpoint access differs from
  what any individual pod sees — reach it directly from the node (or a
  `hostNetwork` pod) rather than assuming pod-level metadata access
  applies. Full cloud credential-theft mechanics live in each
  provider's compute reference: `skill_ref('cloud-aws-methodology', 'containers-eks')`, `skill_ref('cloud-azure-methodology', 'compute-containers')`, `skill_ref('cloud-gcp-methodology', 'compute-gke-cloudshell')`.

## Next steps

- Admission-control (Kyverno/OPA) or hardened `SecurityContext` in the way → `references/policy-bypass.md`
- Generic container-runtime escape primitives → `skill_ref('containers-methodology', 'docker-privileged-escape')` (privileged paths, kernel/runtime bugs); versioned n-days → `skill_ref('containers-methodology', 'runtime-escape-advisories')`
- IAM-side EKS/AKS/GKE cloud-identity bridges + metadata theft → `skill_ref('cloud-aws-methodology', 'containers-eks')` (EKS/IRSA/EKS Pod Identity), `skill_ref('cloud-azure-methodology', 'compute-containers')` (AKS/Workload ID), `skill_ref('cloud-gcp-methodology', 'compute-gke-cloudshell')` (GKE/Workload Identity)
