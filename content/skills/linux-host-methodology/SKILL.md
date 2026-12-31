---
name: linux-host-methodology
description: "A shell on a Linux host: container check, sudo, SUID, polkit and PAM escalation to root, credential stores, SSH agents and CA keys, persistence, evasion. Routing spine for any foothold on a Linux host; network services, pivoting and AD-specific work route out to internal-methodology and ad-methodology."
cwe: [CWE-59, CWE-269, CWE-287, CWE-312, CWE-427, CWE-522, CWE-732]
---

# Linux Host Methodology — Routing Spine & Procedure

Entry point once any code execution exists on a Linux host (service exploit, web/app RCE, webshell, upload that runs — see `skill_load('internal-methodology')` step 3). Routes to the references under `references/`, pulled in only when that stage is committed to.

## Using the references

| Reference | Stage |
|---|---|
| `references/linux-privesc.md` | Foothold enumeration (runs without root) **and** local privesc to root — sudo/SUID/capabilities/cron, kernel exploits (flagged), credential hunting, container runtime sockets |
| `references/linux-service-privesc.md` | Root through a privileged service: polkit and udisks, PAM stacks, package managers behind sudo — open when the host has a desktop or polkit actions, custom PAM lines, or a sudo rule naming a package manager |
| `references/linux-discovery.md` | Root-stage host gathering: identity, network, users/sessions, services/listeners, packages, mounts, container detection, AV/EDR, environment, firewall. Without root too: a PHP-FPM listener or socket of another user (port 9000) |
| `references/linux-cred-stores.md` | Credential stores: /etc/shadow (crack-gated), other users' process arguments, keyrings + Kerberos caches, cloud CLI, developer and AI tool tokens, browser stores, app configs, encrypted-at-rest secrets — **read stores before cracking** |
| `references/linux-ssh-creds.md` | SSH agent reuse, keys, certificates and a CA key — open on an agent socket, `*-cert.pub`, `TrustedUserCAKeys` or a `cert-authority` line |
| `references/linux-persistence.md` | Host-level persistence (cron, shell configs, systemd, udev, APT hooks, SSH keys, git hooks) — gated as a `state-change`; somebody else's rootkit met on the host (`/etc/ld.so.preload`, a foreign library in `sshd`) |
| `references/linux-evasion.md` | A scanner or sensor stops an ELF on disk: interpreter piping, memfd_create, /dev/shm, deleted-file exec, argv[0] spoofing, eBPF-sensor honesty |
| `references/linux-cleanup.md` | Close-out: remove registered artifacts exactly as recorded; log/history/timestamp changes are `destructive`-gate only |
| `references/linux-entra-intune.md` | Entra-ID/Intune-joined Linux: Himmelblau root daemon (/tmp symlink, policy cache, IPC, UID collision, sign-in bypass) and tokens asked from `microsoft-identity-broker` over the session D-Bus — open when `himmelblaud-tasks`, `intune-daemon` or `aad-tool`/Entra enrollment is present |

## Procedure (ordered)

1. **Foothold enumeration + container check first** — `skill_ref('linux-host-methodology', 'linux-privesc')` § "Enumeration" runs without root (sudo -l, SUID/SGID, capabilities, cron, kernel/distro versions). If the foothold is a container, walk the escape checklist of `skill_ref('containers-methodology', 'docker-fingerprint')` before host privesc.
2. **Credential stores before cracking** — history files, SSH keys, config-embedded creds and unlocked agents/keyrings from the current session first (`linux-privesc` § Credential Hunting, `linux-cred-stores` and `linux-ssh-creds` low-priv parts). Offline cracking is a gated last resort: `gate_request(kind="crack", target=…, tried=…, next_step=…)`.
3. **Privesc to root** — `skill_ref('linux-host-methodology', 'linux-privesc')`: sudo/SUID/capabilities/cron abuse first; a polkit desktop, custom PAM lines or a package manager in `sudo -l` → `skill_ref('linux-host-methodology', 'linux-service-privesc')`; kernel exploits only after correlating `uname -a`/package versions and flagging (crash-prone; see `skill_load('internal-methodology')` § Actions Worth Flagging). The package versions go to the `cve` helper first, which the handler spawns (`spawn_helper(role="cve", skill="cve-research", …)`) with the exact version and where it was read; a product the map holds at an exact version, the recorded kernel release among them, is booked for you (`cve-research/advisory-lookup`).
4. **Once root: host gathering + harvest** — `skill_ref('linux-host-methodology', 'linux-discovery')` for what the host is worth (loopback services are execution contexts — match recovered creds against them), then `skill_ref('linux-host-methodology', 'linux-cred-stores')` for the stores. Handle everything to the `skill_load('internal-methodology')` harvested-credential standard; Kerberos/domain material → `skill_ref('ad-methodology', 'credential-access')`.
5. **Evasion awareness whenever a sensor blocks tooling** — `skill_ref('linux-host-methodology', 'linux-evasion')`: prefer in-memory/fileless over on-disk ELFs; know that eBPF sensors still see exec events.
6. **Persistence only when re-entry is in scope and gated** — a `state-change` gate per planted item (`rules/core.md` §2), then `skill_ref('linux-host-methodology', 'linux-persistence')`.
7. **Cleanup at close-out** — `skill_ref('linux-host-methodology', 'linux-cleanup')`: registered fixtures removed and verified, nothing else touched; log/history/timestamp changes only under an approved `destructive` gate.

## Family boundary

- Network services, recon, pivoting, data impact → `skill_load('internal-methodology')`.
- Cluster/orchestration escalation (Kubernetes RBAC, API server) → `skill_load('kubernetes-methodology')`.
- AD-specific / Kerberos-domain abuse → `skill_load('ad-methodology')`.
- Entra ID/Intune-joined Linux (Himmelblau, `intune-portal`) → `skill_ref('linux-host-methodology', 'linux-entra-intune')`.
- Windows host → `skill_load('windows-host-methodology')`.
- A Mac (`uname` says Darwin) → `skill_ref('macos-methodology', 'host-baseline')`.

## Next steps

- Credentials in hand → reuse/pivot via `skill_ref('internal-methodology', 'credential-reuse')` and the `pivot-*` references.
- Business-impact proof on this host's data → `skill_ref('internal-methodology', 'data-impact')`.
- Container breakout from a landed container → `skill_ref('containers-methodology', 'docker-fingerprint')`.
- Harvested-credential handling, blast-radius asset awareness, severity framing → `skill_load('internal-methodology')`.

| What is seen | The lead's question | Skill to open |
|---|---|---|
| A cloud CLI profile, a kubeconfig or a runtime socket, met outside a step that asks for it | what does it reach | `cloud-methodology`, `kubernetes-methodology`, `containers-methodology` |
| An account on a network device | what does its configuration show | the vendor's: `skill_ref('network-infrastructure-methodology', 'cisco-ios-nxos-asa')`, `skill_ref('network-infrastructure-methodology', 'junos')` |
| A container runtime's version in the `software` step's answer | is an escape listed for it | `skill_ref('containers-methodology', 'runtime-escape-advisories')` |
