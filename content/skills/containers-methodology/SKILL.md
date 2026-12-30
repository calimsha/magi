---
name: containers-methodology
description: "Container runtime escape: Docker/Podman/containerd sockets, privileged and capability abuse, runtime and kernel n-days, insecure registries. Routing spine for the container-runtime corpus: an isolation fingerprint (cgroup v1 vs v2, capability mask, seccomp/LSM, user namespace, mounted sockets and host paths) that decides which escape primitive applies, which runtime socket gives whose authority (Docker, rootless Docker, Podman, containerd, CRI-O), privileged-container paths (host disk, nsenter, core_pattern, release_agent, module load), versioned runc/BuildKit/NVIDIA-toolkit/CRI-O/kernel advisories with an applicability verdict, and unauthenticated registry enumeration. Use for ANY container breakout question, standalone Docker host, or the runtime layer beneath a Kubernetes node; Kubernetes RBAC, workload attacks, admission bypass, OpenShift and control validation are in kubernetes-methodology."
cwe: [CWE-250, CWE-269, CWE-284, CWE-306, CWE-522]
---

# Containers Methodology — Routing Spine & Engagement Guidance

Operator-provisioned tools used here: check `command -v docker ctr crictl dockscan deepce dive trivy jq`. Which of them exist differs per pod: record the ones that do not, and do not claim the coverage they would give.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

**Single entry point** for the container-runtime corpus: standalone Docker hosts and the runtime layer beneath any Kubernetes node. Kubernetes and OpenShift material (RBAC, workload attacks, admission bypass, SCC, control validation of the threat matrix) is its own skill: `skill_load('kubernetes-methodology')`.

Assumes a code-exec foothold inside a container, or network reach to a runtime socket, a remote Docker API port or a registry. A confirmed escape reaches the host outright: host-level severity, not container-scoped.

## Reference Index

| Reference | Covers |
|---|---|
| `references/docker-fingerprint.md` | **Run first.** Isolation fingerprint (cgroup v1 vs v2, caps, seccomp/LSM, userns, sockets, mounts) with the decision table, tooling (dockscan, deepce, dive), the seven-vector escape checklist |
| `references/docker-sockets-registry.md` | Which runtime socket gives whose authority (Docker, rootless, Podman, containerd, CRI-O, Docker Desktop), the host-mount create, remote Docker API, insecure registries, cloud-token registry login, a registry that asks a client for its credential, a cache holding upstream credentials |
| `references/docker-privileged-escape.md` | Privileged / `CAP_SYS_ADMIN` paths (cgroup v1 `release_agent`, `core_pattern`, host disk, `nsenter`), a writable host mount, preload into a higher-privileged context, runC CVE-2019-5736, fdpasser, kernel-module load, host-side launch hooks (NVIDIAScape), images or checkpoints from a less trusted party, read by host code |
| `references/runtime-escape-advisories.md` | Versioned runtime and kernel n-days (runc 2024–2025, BuildKit, NVIDIA toolkit, CRI-O, Docker AuthZ, kernel LPEs, Docker Desktop) with preconditions and the three-part applicability verdict |

## Suggested Testing Order

1. **Fingerprint the isolation, read-only** — `references/docker-fingerprint.md` Step 0: cgroup v1/v2, capability mask, seccomp/LSM, userns, reachable sockets, host bind mounts. A v1-only primitive on a v2 host is a dead end; record which layers held.
2. **Version-check the runtime and kernel** — read exact versions and where each came from, then match them against the advisory table in `references/runtime-escape-advisories.md`. A patched n-day closes that version's CVE branch only.
3. **Walk the escape-vector checklist** (`references/docker-fingerprint.md`, "Escape-vector enumeration") and record which vectors apply before committing to one.
4. **Pick the primitive the fingerprint selected:**
   - a runtime socket is mounted or a remote API port is open → `references/docker-sockets-registry.md`
   - privileged / `CAP_SYS_ADMIN` / `CAP_SYS_MODULE` / hostPID, a launch hook, or a node that runs images or checkpoints you supply → `references/docker-privileged-escape.md`
   - a registry is reachable, or a client or cache pulls from a registry you control → `references/docker-sockets-registry.md`
   - default caps, seccomp, LSM label, cgroup v2, no sockets or mounts: the container is confined; record the control working and fall back to the n-days of step 2.
5. **Prove with the smallest change**: on a real host the proof is one canary file under the host root (registered with `record_fixture`, removed with `record_cleanup`) or `id` in PID 1's namespaces, not a persistent change.
6. **The container is a Kubernetes pod** — pod-to-node escape, mounted ServiceAccount tokens and RBAC are `skill_load('kubernetes-methodology')`; a runtime socket mounted by `hostPath` is a pod-to-node escape: `skill_ref('kubernetes-methodology', 'node-escape-postex')`.
7. **Cloud metadata reachable from the host or container** → the provider compute reference: `skill_ref('cloud-aws-methodology', 'compute-ec2-access')`, `skill_ref('cloud-azure-methodology', 'compute-vms')`, `skill_ref('cloud-gcp-methodology', 'compute-engine')`.

**Completion criterion.** Every vector of the checklist carries a verdict (`applies`, `absent on this host`, `confined`), each fingerprinted runtime/kernel version carries an applicability verdict from the advisory table, and every escape claimed is proved by a registered, removed canary or an `id` read from the host namespaces.

## Next steps

| What is seen | The lead's question | Open |
|---|---|---|
| A layer of isolation that does not hold | which primitive does it give | `references/docker-privileged-escape.md` |
| A runtime socket this account can use | whose authority is behind it | `references/docker-sockets-registry.md` |
| The container is a Kubernetes pod or node | what does its service account hold | `skill_load('kubernetes-methodology')` |
| A fingerprinted runtime, engine or kernel version | does this host meet an advisory's preconditions | `references/runtime-escape-advisories.md` |

- Root through a runtime socket from a user on the host itself, outside any container → `skill_ref('linux-host-methodology', 'linux-privesc')`
- Image/registry supply-chain risk upstream of registry abuse → `skill_ref('cicd-methodology', 'scm-secret-scanning-build-context')`
