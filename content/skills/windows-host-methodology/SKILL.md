---
name: windows-host-methodology
description: "Windows host post-exploitation: low-priv discovery first, credential stores before cracking, local privesc, gated persistence, AV/EDR evasion awareness. Routing spine for any foothold on a Windows host; network services, pivoting and AD-specific work route out to internal-methodology and ad-methodology."
cwe: [CWE-59, CWE-269, CWE-427, CWE-428, CWE-522, CWE-732]
---

# Windows Host Methodology — Routing Spine & Procedure

Entry point once any code execution exists on a Windows host (service exploit, web/app RCE, webshell, upload that runs — see `skill_load('internal-methodology')` step 3). Routes to the references under `references/`, pulled in only when that stage is committed to.

## Using the references

| Reference | Stage |
|---|---|
| `references/windows-discovery.md` | **Low-privilege host discovery** (no admin needed) + installed-app configs + Windows Recall store + full host gathering — **always first** from a foothold |
| `references/wsl.md` | Secrets in a user's distro read as its `root`, and the WSL2 process and network visibility gap — open when `wsl.exe -l -v` lists a distro |
| `references/windows-cred-stores.md` | Windows credential stores: LSASS/PPL, Credential Guard, Remote Credential Guard, Windows Hello, TPM-bound PRT, DPAPI/browser/Credential Manager/vault, cloud CLI, KeePass, app tokens, offline artifact triage — elevation-gated sections say so; **read stores before cracking** |
| `references/windows-privesc.md` | Local privilege escalation to admin/SYSTEM — enumeration, built-in groups that grant SYSTEM or secrets, service/task misconfig, token/Potato, MSI/DLL/UAC, credential hunting, kernel exploits (flagged) |
| `references/windows-privileged-components.md` | Elevated components and policy surfaces: MSI repair actions, unqualified task/service names, link-following file ops, Point-and-Print, Administrator Protection UAC, dangling COM registration — read when a repair/cleanup/installer/update action or a UAC bypass is in play |
| `references/signed-deployment.md` | In-house signed deployment pipeline (upload/approve portal + engine that installs MSIs as SYSTEM after a signature check) — read the engine's real checks, then get a package through them; every upload is a `state-change` |
| `references/windows-persistence-user.md` · `references/windows-persistence-elevated.md` · `references/windows-persistence-rdp.md` | Re-entry, each item a `state-change`: as a plain user (Run keys, tasks, BITS, COM) · as admin/SYSTEM (services, WMI, Winlogon, IIS) · by RDP (utilman/sethc, shadowing) |
| `references/windows-av-disablement.md` | Defender / third-party AV disablement, exclusions, Security Center, firewall, event-log clearing — loud, flag + sign-off first |
| `references/windows-evasion.md` | AV/EDR evasion **hub**, first when a tool is blocked: identify the product, run in-memory first, decision flowchart |
| `references/windows-evasion-loaders.md` | AMSI flags a script or an unsigned PE will not run: donut PE-to-shellcode, LOLBin proxies (OpenSSH, `code-tunnel` and `wslc` among them), AMSI/ETW bypass, ntdll unhooking, direct/indirect syscalls |
| `references/windows-evasion-syscalls.md` | Injection is caught, or Sysmon runs: detection-aware primitives, the events they raise, PPID/cmdline laundering |
| `references/windows-evasion-policy.md` | AppLocker, WDAC or `ConstrainedLanguage` refuses, an ASR rule blocks, or an admin foothold allows a component downgrade: bypasses, on-disk PE hygiene + cloud detonation, gated EDR-tampering/BYOVD tier |
| `references/windows-cleanup.md` | Close-out: remove registered artifacts exactly as recorded; log/history/timestamp tampering is `destructive`-gate only |

## Procedure (ordered)

1. **Low-priv discovery first** — `skill_ref('windows-host-methodology', 'windows-discovery')`: identity/privileges/groups, listening (incl. loopback-only) and established sockets, installed software, services/tasks, shares, firewall, environment, AV product. Decides what the host is worth and where to spend elevation effort; feeds the internal service references for anything listening.
2. **Credential stores before cracking** — read installed-app configs and every low-priv-readable store first (`windows-discovery` § Installed Application Configs, `windows-cred-stores` low-priv parts). Offline cracking is a gated last resort: `gate_request(kind="crack", target=…, tried=…, next_step=…)`.
3. **Privesc if not elevated** — `skill_ref('windows-host-methodology', 'windows-privesc')`; MSI repair, unqualified task/service names, link-following cleanup, Point-and-Print and Administrator Protection surface → `skill_ref('windows-host-methodology', 'windows-privileged-components')`. Kernel exploits are crash-prone: correlate build/KB first and flag before running (see `skill_load('internal-methodology')` § Actions Worth Flagging). The build and its installed updates (`internal-methodology/os-build`, `windows-host-methodology/patch-level`) go to the `cve` helper: from the foothold, record `os-build` again with its update revision (`ver`, or `CurrentBuild`.`UBR` from the registry). The coordinator books `cve-research/advisory-lookup` again for the exact build, and each CVE it records with exploit code is a facet of the row.
4. **Once admin/SYSTEM: harvest the credential stores** — `skill_ref('windows-host-methodology', 'windows-cred-stores')` (LSASS with PPL/Credential-Guard checks, DPAPI + vault, cloud CLI, KeePass, tokens; offline triage of pulled artifacts). Handle everything to the `skill_load('internal-methodology')` harvested-credential standard; domain-joined hosts → `skill_ref('ad-methodology', 'credential-access')` for the AD-specific material.
5. **Evasion awareness whenever AV/EDR blocks tooling** — start at the hub `skill_ref('windows-host-methodology', 'windows-evasion')`, then the loader/syscall/policy references by what is blocking.
6. **Persistence only when re-entry is in scope and gated** — a `state-change` gate per planted item (`rules/core.md` §2), then `windows-persistence-user` / `windows-persistence-elevated` / `windows-persistence-rdp`. AV disablement to make room for a binary is the loud fallback: `windows-av-disablement`, flagged for operator sign-off first.
7. **Cleanup at close-out** — `skill_ref('windows-host-methodology', 'windows-cleanup')`: registered fixtures removed and verified, nothing else touched; log/history/timestamp tampering only under an approved `destructive` gate.

## Family boundary

- Network services, recon, pivoting, data impact → `skill_load('internal-methodology')` (its spine has the recon-to-pivot order and the service-surface references).
- Domain-joined host, AD-specific objects/trusts → `skill_load('ad-methodology')`; the two families are used together on a mixed network.
- Linux host → `skill_load('linux-host-methodology')`.
- A Mac (`sw_vers` answers) → `skill_ref('macos-methodology', 'host-baseline')`.

## Next steps

- Credentials in hand → reuse/pivot via `skill_ref('internal-methodology', 'credential-reuse')` and the `pivot-*` references.
- Business-impact proof on this host's data → `skill_ref('internal-methodology', 'data-impact')`.
- Harvested-credential handling, blast-radius asset awareness, severity framing → `skill_load('internal-methodology')`.

| What is seen | The lead's question | Skill to open |
|---|---|---|
| A cloud CLI profile, a kubeconfig or a runtime pipe, met outside a step that asks for it | what does it reach | `cloud-methodology`, `kubernetes-methodology`, `containers-methodology` |
| An account on a network device | what does its configuration show | the vendor's: `skill_ref('network-infrastructure-methodology', 'cisco-ios-nxos-asa')`, `skill_ref('network-infrastructure-methodology', 'junos')` |
