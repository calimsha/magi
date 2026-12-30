
# Kubernetes Exposure & In-Pod Attacks — Reaching Services, Network Position, Kubelet API

Operator-provisioned tools used here: check `command -v kubectl kubeletctl websocat etcdctl`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `kubernetes-methodology` (also the RBAC/enumeration background). Assumes an existing foothold (a pod shell
or a K8s credential), or network reach to the cluster for the exposure enumeration. Generic runtime escape → `skill_ref('containers-methodology', 'docker-privileged-escape')`.

## Enumerating and reaching exposed services

**Kubernetes Service types**, cheapest to most externally reachable:
`ClusterIP` (internal-only, reachable through `kubectl proxy` at
`/api/v1/namespaces/<ns>/services/<svc>:<port>/proxy/`), `NodePort`
(**30000–32767** on every node; a `Local` traffic policy can hide
endpoints during testing), `LoadBalancer`, `externalIPs`
(routes traffic for an arbitrary destination IP into the Service:
a hijack risk if a non-admin can set it; deprecated in
v1.36
with warnings only; kube-proxy keeps serving it until v1.40 at the earliest), and `ExternalName` (a bare CNAME, no proxying —
if an Ingress or mesh resolves it, this can
turn into SSRF against an internal-only target). **EndpointSlices**
(`kubectl get endpointslices -A`) show the *actual* backends a Service
routes to. Compare them with the Service's selector: with `create` on
Endpoints/EndpointSlices, a selectorless Service of yours behind a load
balancer or Ingress can name another namespace's pod IP, a path upstream
does not close.
The default `edit` and `admin` roles lost that right in clusters created
since v1.22; upgraded ones may keep it (`kubectl auth can-i create
endpointslices -n <own-ns>`). To prove it, point at a canary pod in a second
namespace of yours (`state-change`; delete both objects afterwards).
**Ingress** and the **Gateway API**
(`Gateway`/`HTTPRoute`/`GRPCRoute`/`TLSRoute`/`TCPRoute`/`UDPRoute`,
plus `ReferenceGrant` for cross-namespace backends) sit in front of
Services as routers — check every Route kind: the non-HTTP ones can
expose databases, brokers and admin ports that a read of Services alone
misses. A quick sweep: `kubectl get svc,ingress -A | grep -v ClusterIP`.

**Kubernetes infrastructure ports** — scan them whatever
`kubectl get svc` shows, since most are not Service objects:

| Port | Service | Notes |
|---|---|---|
| 443, 6443, 8443 | kube-apiserver | 8443 is Minikube's default |
| 8080 | kube-apiserver | insecure, no auth |
| 10250 | kubelet | full HTTPS API |
| 10255 | kubelet | unauthenticated read-only HTTP (disabled by default / removed on modern clusters — a hit means a badly dated or misconfigured node) |
| 10256 | kube-proxy | health check |
| 2379 | etcd | |
| 4194 | cAdvisor | container metrics |
| 44134 | Tiller (Helm v2) | legacy, implies old cluster |
| 30000–32767 | NodePort range | |

```bash
nmap -n -T4 -p 443,2379,4194,6443,8443,8080,10250,10255,10256,30000-32767,44134 <target>/16
```

Per-service probes: kube-apiserver — `curl -k https://<ip>:6443/api/v1`,
`/healthz`; kubelet — `curl -k https://<ip>:10250/pods` (`Unauthorized`
means auth is enforced; a bare `200` on a resource path, not a health
endpoint, means it isn't) or the unauthenticated `curl http://<ip>:10255/pods`;
etcd — `curl -k https://<ip>:2379/version`, and if reachable without
auth, `etcdctl --endpoints=http://<ip>:2379 get / --prefix --keys-only`
dumps every key including Secrets. **Anonymous kube-apiserver access**:
a `403` on a resource path still proves you're authenticated as
`system:anonymous` and merely lack authorization — a `200` means look
for a RoleBinding granting `system:anonymous`/`system:unauthenticated`
directly. [Kubeletctl](https://github.com/cyberark/kubeletctl) automates
kubelet enumeration (`kubeletctl pods`) and exploitation
(`kubeletctl exec <cmd>`) once anonymous access is confirmed.

**Service mesh surfaces** (Istio/Linkerd/Cilium): `kubectl get ns --show-labels | egrep
'istio|linkerd|cilium'`, `kubectl get crd | egrep 'istio.io|linkerd.io|
gateway.networking.k8s.io|cilium.io'`, `kubectl get svc -A | egrep
'istio|envoy|linkerd|kiali|jaeger|hubble'`. Check mTLS mode (permissive
migration modes still accept plaintext), unmeshed/opted-out namespaces,
and exposed Envoy admin/config-dump endpoints (can leak routes,
upstream targets, and certificate identity). An unmeshed pod, a skipped
port, or a direct pod-IP path bypasses mesh-layer policy.

**OSINT for exposed clusters**: `crt.sh` queries for `k8s.%.<domain>`-
shaped certificate identities, GitHub code search for leaked kubeconfigs
or `type: LoadBalancer`/`NodePort` manifests, and correlating cloud
load-balancer names/tags. A public Ingress serving an app is normal; an
exposed kubelet, etcd, dashboard, or CI/CD deploy-control endpoint is not.

## Attacking from inside a pod

**Same-node network attacks (ARP/DNS spoofing).** By default every container on the same node shares a Layer-2 bridge (`cbr0` or CNI-equivalent) **regardless of namespace** — ARP spoofing works between any two same-node pods; `NET_RAW` capability (present by default) is all it takes. If a pod lands on the same node as the cluster's DNS pod, ARP-spoofing the bridge↔DNS-pod link rewrites DNS responses cluster-wide for anyone routed through that node. Forge the reply with the DNS pod's own IP as source, not the Service ClusterIP (NAT'd at the bridge) nor the malicious pod's: otherwise it fails silently. [kube-dnsspoof](https://github.com/danielsagi/kube-dnsspoof) automates this with a hosts-mapping file. **Before assuming any of this works, check enforcement**: `NetworkPolicy` is enforced by the CNI, so the object can exist with zero effect — confirm with real traffic, and check for `CiliumNetworkPolicy`/`CiliumClusterwideNetworkPolicy`, Calico's `GlobalNetworkPolicy`, and the `AdminNetworkPolicy`/`BaselineAdminNetworkPolicy` CRDs, which can carry explicit-deny/cluster-scoped rules a plain `NetworkPolicy` read would miss. Write access to the `coredns` ConfigMap in `kube-system` poisons DNS the same way through RBAC (`references/rbac-privesc.md`). Both redirect other workloads' traffic: a `state-change` gate, one canary name, the ARP entries or ConfigMap restored afterwards.

**A policy the datapath does not enforce.** The CNI translates an accepted policy, and options turned on for performance or routing change the translation. In Cilium: a peer written as only an `ipBlock` can admit every pod of the policy's namespace when a custom cluster name is set; ingress policy can be skipped for traffic through an L7 Service (Envoy, GAMMA) to a backend on the client's own node, under per-endpoint routing (on by default with cloud IPAM such as EKS ENI) without BPF host routing; host policy can let pods of other nodes through with native routing, WireGuard and node encryption together. Signal: a CNI with non-default routing, encryption or cluster naming (`kubectl -n kube-system get cm cilium-config -o yaml`), and a policy that isolates something worth reaching. Test from pods you own, or may create: connect to the protected port from the same and another namespace, from the same and another node, and compare each with the policy text; `hubble observe` shows the verdict where Hubble runs. Proof: a connection the policy forbids completes, while a control connection it also forbids is dropped. Not it: a CNI that enforces no policy at all (report that instead), or an allow from a second policy, since policies add up. Check the version and settings against Cilium's advisories with `cve`.

**Kubelet API: authentication, authorization, and the WebSocket
bypass.** The kubelet exposes its own HTTPS API (see the port table
above), independently authenticated from the API server. **Auth**: any
of three methods, checked in order — anonymous (default:
`--anonymous-auth=true`, resolves to `system:anonymous`), webhook (any
bearer token accepted for identity purposes, resolved via a
`TokenReview` call back to the API server), or X.509 client certs.
**Authz**: default mode `AlwaysAllow`; `Webhook` mode
calls `SubjectAccessReview` on the API server per request. HTTP verbs
map to RBAC verbs the normal way (`GET`→`get`/`list`/`watch`,
`POST`→`create`, `PUT`→`update`, `PATCH`→`patch`, `DELETE`→`delete`),
and every kubelet path maps to resource `nodes` with a path-derived
subresource (`/stats/*`→`nodes/stats`, `/logs/*`→`nodes/log`, most
others→`nodes/proxy`). **The bypass**: `/exec`, `/run`, `/attach`, and
`/portforward` have no dedicated subresource mapping and fall to the
catch-all `nodes/proxy` — and because a WebSocket handshake is
an HTTP `GET`, the kubelet authorizes it as verb `get`, not
`create`, at the moment of the initial handshake, with **no second
authorization check after the protocol upgrade**. A token holding only
`get` on `nodes/proxy` is enough
to open a WebSocket directly to the kubelet and execute commands in any
pod on that node:

```bash
kubectl auth can-i --list | grep "nodes/proxy"
websocat --insecure --header "Authorization: Bearer $TOKEN" \
  --protocol "v4.channel.k8s.io" \
  "wss://$NODE_IP:10250/exec/$NAMESPACE/$POD/$CONTAINER?output=1&error=1&command=id"
```

The equivalent request routed *through* the API server's proxy path (`POST /api/v1/nodes/<node>/proxy/exec/...`) is correctly denied (verb `create`). It is also a detection gap: audit logs show only the kubelet's own `subjectaccessreviews` calls, never a `pods/exec` event. Fine-grained kubelet subresources (`nodes/pods`, `nodes/healthz`, `nodes/configz`, stable as of v1.36) grant narrower read access: a token scoped to those does not have this exposure. Check the **Checkpoint API** (`POST /checkpoint/<ns>/<pod>/<container>`, default-enabled since v1.30) too — a container checkpoint can capture process memory, and therefore live tokens/keys/secrets, written under the kubelet's checkpoint directory. Each call leaves an archive on the node's disk, so repeated calls fill it: one call, on a pod of yours.

**Discovery from inside a pod**: `kubectl get svc -A`, the port table above
plus `80,9090,9100`, and sniffing local traffic if the pod shares a network
path with another service's cleartext protocol.

**Helm release objects as a credential store.** Helm 3 stores each revision as a Secret named `sh.helm.release.v1.<release>.v<rev>` in the release namespace (cluster add-ons usually sit in `kube-system`). Its `release` value is the chart, rendered manifests and user-supplied values, so `get secrets` on that namespace reaches credentials the installing chart was given. List names read-only; reading a value is credential collection and the decoded content goes to the loot store, not the report:

```bash
kubectl get secrets -A | grep sh.helm.release.v1
kubectl get secret <name> -n <namespace> -o jsonpath='{.data.release}' \
  | base64 -d | base64 -d | gzip -d | jq '.config, .chart.metadata'
```

### A GPU shared between pods is not isolated until shown

**Assumption:** a pod that requests one `nvidia.com/gpu` has a GPU to itself.
**Signal:** `/dev/nvidia*` or `nvidia-smi` in the pod; a node label `nvidia.com/gpu.sharing-strategy`
(`time-slicing`, `mps`; `none` is unshared) or `nvidia.com/gpu.replicas` above 1, a `gpu.product` ending `-SHARED`,
an `nvidia.com/gpu.shared` resource, or more `nvidia.com/gpu` in the node's capacity than it has GPUs.
**Test:** read-only:

```bash
env | grep -E '^(NVIDIA|CUDA)_'
nvidia-smi -L                      # a MIG- device, or the whole GPU
nvidia-smi --query-gpu=uuid,mig.mode.current,memory.used,memory.total --format=csv   # memory your pod did not allocate: another client, or the driver's own share
kubectl get node "<node>" -o json | jq '.metadata.labels | with_entries(select(.key | startswith("nvidia.com/")))'   # needs node read
```

Read the mode:

- time-slicing has no memory or fault isolation between replicas;
- MPS separates address spaces and caps each client, but a fatal fault reaches every client of that GPU;
- MIG isolates memory and faults for the pod that holds a `MIG-` device, unless that device is time-sliced itself
  (`nvidia.com/mig-<profile>.replicas` above 1).

Do not load the GPU, fault it or read memory you did not write.
**Proof:** a time-sliced or MPS GPU on a node that takes other tenants' pods (for MPS, report the shared faults
only), or a GPU listed in a pod that requested none: compare the list with the node's GPUs, all may be exposed.
**Not it:** replicas on a node that runs one tenant only.

**Node DoS.** Containers are unbounded by default (no `resources`
limits, no `LimitRange`): `stress-ng --vm 2 --vm-bytes 2G --timeout 30s`
in a pod can exhaust the node's memory; `kubectl top pod` shows it. It
is an availability test for every workload on the node: run it only on a disposable node pool the operator names, after the read-only limits/quota/APF check in `references/matrix-collection-impact.md` (Impact).

## Next steps

- RBAC privilege-escalation catalog for a token held from here → `references/rbac-privesc.md`
- Pod-to-node escape and node/cluster post-exploitation → `references/node-escape-postex.md`
- Admission-control (Kyverno/OPA) or hardened `SecurityContext` in the way → `references/policy-bypass.md`
