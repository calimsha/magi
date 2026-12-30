# Container Runtime & Kernel n-days — Advisory-Driven Escape Checks

Operator-provisioned tools used here: check `command -v docker runc containerd ctr crictl kubectl trivy`. If a required tool is missing, hand back its
exact prerequisite; workers do not install it (`rules/core.md` §5). Other branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `containers-methodology`. Reading versions is read-only. A version inside an advisory's affected range is a **lead**; it
becomes a finding only when the advisory's precondition holds in this environment and no compensating control applies. Running an escape PoC on an engagement host is
`state-change`/`noise`-gated: several of these overwrite host binaries, kill containers or panic kernels. Reproduce on an owned lab runtime of the same version; on the host the deliverable is the version
evidence plus the precondition check, unless the operator approves a specific proof.

Use after `references/docker-fingerprint.md` Step 0 has told you what isolation you face. Check this list **before** spending time on a technique.

## Step 1 — read exact versions, and write down where each came from

| Component | Read it with |
|---|---|
| Docker Engine, bundled containerd/runc, cgroup driver | `docker version`; `docker info --format '{{.ServerVersion}} cgroup={{.CgroupVersion}} {{.SecurityOptions}}'` |
| runc / containerd on a host you hold | `runc --version`; `containerd --version`; `ctr version` |
| Kubernetes nodes (any kubeconfig that lists nodes) | `kubectl get nodes -o custom-columns=NODE:.metadata.name,RUNTIME:.status.nodeInfo.containerRuntimeVersion,KERNEL:.status.nodeInfo.kernelVersion,OS:.status.nodeInfo.osImage` |
| CRI endpoint | `crictl --runtime-endpoint unix:///path/to.sock version` |
| BuildKit | `docker buildx version`, `buildctl --version`, the builder image tag |
| NVIDIA Container Toolkit / GPU operator | `nvidia-ctk --version`, `nvidia-container-cli --version`; operator and device-plugin image tags in the cluster |
| Kernel | `uname -r` (inside a container this **is** the host kernel); distro package: `dpkg -l 'linux-image-*'` / `rpm -q kernel` |
| Docker Desktop | Settings → About / release version (the engine runs inside its VM) |

From inside a bare container the runtime version is usually not visible: say "runtime version unknown" and ask for node access (or hand the question to whoever holds the cluster credential) instead of guessing from the image.
Completion criterion: a table `component | exact version | how it was read`.

## Step 2 — match against vendor advisories (not blog posts), via the `cve` helper

A handler gives its `cve` helper (skill `cve-research`) each product, the exact version and where it was read; other roles hand the table back. Primary sources: the GitHub security advisories of
`opencontainers/runc`, `containerd/containerd`, `moby/moby`, `moby/buildkit`, `cri-o/cri-o`, `containers/podman`; NVIDIA's security bulletins for the toolkit; the distro's CVE tracker and package changelog for kernels and for
distro-patched runtimes; CISA's Known Exploited Vulnerabilities catalog for what is exploited in the wild. The table below is a **starting set, not an exhaustive list**: the live feeds win.

| ID | Component and affected range (advisory) | Precondition the attacker must have | What it is |
|---|---|---|---|
| **CVE-2024-21626** ("Leaky Vessels") | runc ≥ 1.0.0-rc93, ≤ 1.1.11; fixed 1.1.12 (GHSA-xr7r-f8xq-vfvv) | start a container whose `process.cwd` the attacker sets (malicious image/`WORKDIR`, e.g. `/proc/self/fd/<n>`), or have an admin run `runc exec --cwd <path>` for a path the attacker can swap for a symlink | leaked fd to the host's `/sys/fs/cgroup` lets the process work in the host mount namespace: host filesystem access, and via `/proc/self/exe`-style overwrite of host binaries |
| **CVE-2025-31133**, **CVE-2025-52565**, **CVE-2025-52881** | runc: 31133 ≤ 1.2.7 / 1.3.0-rc.1–1.3.2 / 1.4.0-rc.1–rc.2; 52565 ≥ 1.0.0-rc3 within the same ranges; 52881 ≤ 1.2.7 and the 1.3.x/1.4.0-rc ranges; fixed 1.2.8, 1.3.3, 1.4.0-rc.3 (GHSA-9493-h29p-rfm2, GHSA-qw9x-cqr3-wc7r, GHSA-cgrx-mc8f-2prm) | ability to start a container with a crafted configuration/mount layout (image or pod spec you control): read each advisory for the exact precondition | container escape via masked-path abuse through mount races (31133), `/dev/console` mount and related races (52565), and arbitrary-write gadgets with procfs write redirects (52881) |
| **CVE-2024-23651**, **CVE-2024-23652**, **CVE-2024-23653** | BuildKit < 0.12.5 | control over a Dockerfile/build frontend that the host builds (CI building untrusted contributions: `skill_ref('cicd-methodology', 'scm-secret-scanning-build-context')`) | cache-mount race (23651), `RUN --mount` cleanup removing a file outside the container (23652), interactive-container API running with elevated privileges without the `security.insecure` entitlement (23653) |
| **CVE-2024-0132**, **CVE-2025-23359**, **CVE-2025-23266** | NVIDIA Container Toolkit: 0132 < 1.16.2; 23359 is a TOCTOU in default configuration (the NVIDIA bulletin gives its fixed version); 23266 < 1.17.8, with k8s-device-plugin < 0.17.3 and gpu-operator < 25.3.2 | a GPU container launched through the toolkit with an image or environment you control (23266: the `LD_PRELOAD` host-hook case in `references/docker-privileged-escape.md`) | crafted image reaches the host filesystem (0132/23359); host-side createContainer hook loads an attacker library as root (23266) |
| **CVE-2024-3154** | CRI-O ≥ 1.29.0 ≤ 1.29.3 (fix 1.29.4); ≥ 1.28.0 ≤ 1.28.5 (1.28.6); ≤ 1.27.5 (1.27.6) | create a pod with an arbitrary annotation (any pod-create right on a CRI-O node) | arbitrary systemd property injected through a pod annotation: arbitrary action on the host |
| **CVE-2024-41110** | Docker Engine ≥ 19.03.0 < 23.0.15; ≥ 24.0.0 < 25.0.6; ≥ 26.0.0 < 26.1.5 (and later fixed lines per advisory) | an **AuthZ plugin** is in use, and the attacker is an Engine API client | a specially crafted API request reaches the plugin without its body, so a plugin may allow a request it would deny (only matters where AuthZ is the control) |
| **CVE-2020-15257** | containerd < 1.3.9; ≥ 1.4.0 < 1.4.3 | a container sharing the host network namespace (`hostNetwork`) running as uid 0 | containerd-shim API on an abstract unix socket reachable from the container |
| **CVE-2022-0492** | Linux kernel, cgroup v1 `release_agent` write path; distro backports vary | cgroup **v1** hierarchy, ability to create a user namespace, and no seccomp/AppArmor/SELinux profile blocking `unshare`/`mount` | the v1 `release_agent` technique without full privilege |
| **CVE-2022-0847** ("Dirty Pipe"), **CVE-2022-0185**, **CVE-2023-0386**, **CVE-2024-1086** | Linux kernel (distro advisory decides, see below); all four are in CISA's KEV catalog | a shell in the container on an unpatched host kernel; 0185 and 1086 additionally need user namespaces; confinement can block the entry syscalls | shared-kernel privilege escalation that crosses the container boundary: pipe-buffer overwrite (0847), fsconfig heap overflow (0185), overlayfs setuid copy-up (0386), nf_tables use-after-free (1086) |
| **CVE-2025-9074** | Docker Desktop, fixed 4.44.3 | a container on the developer machine | containers reach the engine API at `192.168.65.7:2375` unauthenticated |
| **CVE-2019-5736** | runc ≤ 1.0-rc6, Docker < 18.09.2 | root in a container being `exec`ed/started | host `runc` overwrite (historic, `references/docker-privileged-escape.md`) |

## Step 3 — decide applicability, one row at a time

For each candidate: (a) **range**: is the exact version inside the advisory's affected range *and below its fixed version*? For distro packages the upstream number does not decide: `apt changelog <pkg>` / `rpm -q --changelog <pkg> | grep CVE-<id>` shows whether the
distro backported the fix. (b) **precondition**: do you (or the threat actor in scope) hold the capability the third column names — pod-create right, ability to build an image, a GPU job, hostNetwork? (c) **compensating control**: did `references/docker-fingerprint.md` Step 0 show seccomp, an LSM label, userns remapping (`hostUsers: false` on a pod) or cgroup v2 that
removes the entry point? Record one verdict per row: **applicable** (all three), **not applicable** (patched, precondition absent or control holds — with the evidence), or **unknown** (version unreadable: hand-back with the exact request).

## Step 4 — prove it, or stop at the lead

- **Lab reproduction first**: an owned VM with the same runtime/kernel version. Leaky Vessels' read-only proof on that VM: `docker run --rm -w /proc/self/fd/7 alpine ls -l ../../../` (the fd number depends on `runc`'s open order, so try nearby fds) lists the host's root rather than the container's. **Negative control**: the same command on a patched runc must fail with the cwd check.
- **On the engagement host**: report the version, the advisory ID, the precondition verdict and the remediation (upgrade to the fixed version); a destructive or kernel-affecting proof needs the operator's approval and a revert plan.
- A pod-create right (CRI-O CVE-2024-3154, runc crafted-config set) is already a high-impact RBAC finding on its own (`skill_ref('kubernetes-methodology', 'rbac-privesc')`); the CVE tells you why it is node-root rather than namespace-scoped.

## Evidence

`/workspace/evidence/`: the version table (component, exact version, source), each candidate row with advisory ID, URL, the three-part verdict and the proof or reason none was run. Remediation text: the fixed version from the advisory, and the compensating controls that would have held (seccomp default, user namespaces, cgroup v2, no
runtime sockets in pods).

## Next steps

- Applicable runtime n-day with a socket or mount primitive → `references/docker-sockets-registry.md` (sockets), `references/docker-privileged-escape.md` (privileged paths); pod-level pivot → `skill_ref('kubernetes-methodology', 'node-escape-postex')` pod-to-node escape.
- Kernel LPE to apply from a container shell → `skill_ref('linux-host-methodology', 'linux-privesc')`; the gating rules for kernel code are in `skill_ref('binary-methodology', 'platform-variants')`.
- Builder or CI host running BuildKit on untrusted input → `skill_ref('cicd-methodology', 'scm-secret-scanning-build-context')`.
- Advisory lookup for any version in the table above → the `cve` helper (`skill="cve-research"`), with product, exact version and source.
