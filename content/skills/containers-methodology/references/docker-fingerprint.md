
# Containers Docker Fingerprint — Isolation Read, Tooling & Escape-Vector Coverage

Operator-provisioned tools used here: check `command -v dockscan`, `command -v deepce`, `command -v dive`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `containers-methodology`. This page
assumes an existing code-exec foothold inside a container or network reach to a
Docker socket/API. A confirmed escape reaches the host outright — host-level
severity, not container-scoped. Run this Docker reference first; the primitives live in `references/docker-sockets-registry.md` (runtime sockets, insecure registries) and `references/docker-privileged-escape.md` (privileged/capability paths, kernel/runtime bugs).

## Reconnaissance & tooling

- **[dockscan](https://github.com/kost/dockscan)** — audits a reachable Docker installation (local socket or remote TCP) for known misconfigurations.
- **[deepce](https://github.com/stealthcopter/deepce)** — Docker enumeration. Run it with no exploit option: those belong to the escape references.
- **[dive](https://github.com/wagoodman/dive)** / **[dlayer](https://github.com/orisano/dlayer)** — inspect image layers for leaked secrets or build artifacts.

## Step 0 — fingerprint the isolation (read-only), then choose the primitive

```bash
stat -fc %T /sys/fs/cgroup                         # cgroup2fs = v2 unified; tmpfs = v1 (hybrid: also look for /sys/fs/cgroup/unified)
cat /proc/self/cgroup                              # a single "0::/…" line = v2; numbered controller lines = v1
grep -E 'CapEff|CapBnd|NoNewPrivs|Seccomp' /proc/self/status   # Seccomp: 2 = a filter is active; decode the mask: capsh --decode=<CapEff>
cat /proc/self/attr/current                        # AppArmor profile (docker-default (enforce) / unconfined) or SELinux label (…container_t…); empty or "Invalid argument" = no LSM label
cat /proc/self/uid_map                             # "0 0 4294967295" = no user-namespace remap; another base = remapped (container root is not host root)
cat /proc/sys/user/max_user_namespaces; unshare -Ur id 2>&1 | head -1    # can an unprivileged process create a user namespace here?
ls -l /var/run/*.sock /run/*.sock /run/*/*.sock 2>/dev/null               # reachable runtime sockets and their owner/mode
findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS | grep -v -E 'proc|sysfs|cgroup|devpts|mqueue'   # host bind mounts and their options
ls /dev | head -20; lsblk 2>/dev/null | head -5   # host block devices visible = privileged-class container
```

Read the result as a decision:

| Observed | Meaning | Go to |
|---|---|---|
| `cgroup2fs`, full `CapEff` (`0000003fffffffff`/`000001ffffffffff` depending on kernel), populated `/dev` | privileged on a v2 host: **no `release_agent`** | version-independent privileged paths in `references/docker-privileged-escape.md` (host disk, `nsenter`, `core_pattern`, module load) |
| v1 or hybrid hierarchy + `CAP_SYS_ADMIN` + AppArmor/seccomp unconfined | `release_agent` abuse is possible | the cgroup v1 section of `references/docker-privileged-escape.md` |
| v1 hierarchy, default caps, default seccomp, unprivileged user namespaces allowed, unpatched kernel | CVE-2022-0492 class | `references/runtime-escape-advisories.md` (kernel version gate) |
| default caps + `Seccomp: 2` + AppArmor/SELinux label + v2 + no sockets/mounts | confined: record the control working | remaining paths are bind-mounted host paths and runtime/kernel n-days (`references/runtime-escape-advisories.md`) |
| runtime socket mounted | whose authority? | "Which socket" in `references/docker-sockets-registry.md` |
| `CAP_SYS_MODULE` | host kernel module load | kernel-module paragraph in `references/docker-privileged-escape.md` |
| `CAP_SYS_PTRACE` + `hostPID` | inject into a host process | `skill_ref('kubernetes-methodology', 'node-escape-postex')` pod-to-node |
| `CAP_DAC_READ_SEARCH` retained (Docker drops it by default) | `open_by_handle_at` can read host files by handle (the "Shocker" class) when the container shares the host filesystem's handles | conditional historic primitive; confirm the cap is present before trying |

**User namespaces in Kubernetes** are a pod field, `spec.hostUsers: false`, on by default in the cluster since v1.33 but opted into per pod (containerd 2.0+, a kernel with idmapped mounts). Read both the field and `uid_map`. With a remapped map, every capability above holds inside the namespace only: a full `CapEff` is not host privilege, and the leaked-file-descriptor and cgroup `release_agent` classes are largely contained. Record it and check that a primitive still reaches the host before calling a runtime or kernel row applicable.

Seccomp, AppArmor and SELinux are controls to *read*, not to defeat: a default profile blocks `mount`, `unshare`, `keyctl` and writes to `/proc/sys` for an unprivileged container. The finding is a profile set to `Unconfined`/`--privileged`/permissive, or a kernel/runtime bug that sidesteps it; there is no generic bypass, so record which layers held.

## Escape-vector enumeration — cover the surface before committing to one

Walk the whole checklist and record which vectors apply before committing to one:

1. **Mounted `docker.sock` / reachable Docker API** — check **perms, not just presence**: a
   mounted `/var/run/docker.sock` is typically `root:docker 0660`, so a **non-root** in-container
   user *cannot* use it. Mounted ≠ usable — you need a root or `docker`-group context inside the
   container first (same for a TLS-fronted remote API with no client cert).
2. **Privileged / capability differential across *allowed* images** — the container you're in may
   be unprivileged while a *different* image the platform is allowed to run is `--privileged` or
   carries `CAP_SYS_ADMIN`. Reason over a per-image matrix: run-user × caps × `--privileged` ×
   entrypoint.
3. **A higher-privileged process or image in the container** — note whether its entrypoint is
   dynamically linked (`file`/`ldd`); what that gives is in `references/docker-privileged-escape.md`.
4. **Shared-kernel LPE** — one kernel, no VM boundary: a host-kernel privesc from inside the
   container escapes outright (`linux-host-methodology` → `skill_ref('linux-host-methodology', 'linux-privesc')`).
5. **Runtime CVEs** — runC overwrite (`references/docker-privileged-escape.md`), BuildKit/containerd advisories — version-check the
   *runtime*, not just the image.
6. **Host-side helpers invoked at container launch** — OCI hooks and toolkit shims that run on the
   host as root when a container *starts* (see the launch-hook escape in `references/docker-privileged-escape.md`).
7. **Host directories bind-mounted in** — read `/proc/self/mountinfo` (or `findmnt`) for host paths
   mounted read-write; what a writable one gives is in `references/docker-privileged-escape.md`.

The data to pick the vector (toolkit versions, mount table, caps, entrypoint linkage) is usually already on the box.

## Next steps

- Same isolation-boundary techniques for the K8s pod/namespace model → `skill_ref('kubernetes-methodology', 'node-escape-postex')`
- Root through a runtime socket from a user on the host itself, outside any container → `skill_ref('linux-host-methodology', 'linux-privesc')`
- Common upstream: pickle/`torch.load` RCE dropping into a model-load container → `llm-testing-supply-chain` `skill_ref('llm-testing-supply-chain', 'deserialization')`
