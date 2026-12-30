---
name: macos-methodology
description: "macOS host review covers SIP/Gatekeeper posture, TCC grants, keychain and authorization rights, code signing, XPC helpers, launchd and MDM profiles. Read-only security review of Macs the engagement owns or is authorized to test — OS patch gap, SIP/Gatekeeper/FileVault/firewall baseline, local accounts, sudo/PAM and Authorization Services rights, TCC.db grant review and privilege inheritance, keychain ACL and trust-store review, entitlement and hardened-runtime inventory, XPC and privileged-helper caller validation, launchd/Background Task Management persistence review, configuration-profile and PPPC review — with proofs run only on owned fixtures. Use when the target is a macOS laptop/desktop/server (shell access, an offline app bundle, plist, profile or TCC.db copy), not an iOS app, a network service, or a bare Mach-O."
cwe: [CWE-269, CWE-284, CWE-427, CWE-522, CWE-732, CWE-863]
---

# macOS Methodology — Host Authorization & Platform Controls Review

Operator-provisioned tools used here: check `command -v ssh`, `command -v plistutil`, `command -v sqlite3`, `command -v llvm-objdump-19`, `command -v rcodesign`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

The pod is Linux; macOS tools are not. `csrutil`, `codesign`, `spctl`, `security`, `launchctl`, `profiles`,
`sfltool`, `tccutil` and `dscl` exist only on a Mac. Two access paths decide what this engagement can claim:

| Path | What you have | What it supports |
|---|---|---|
| **Live Mac** | a shell on an in-scope Mac (SSH or the operator's remote-exec channel; the destination passes the scope check like any host, `rules/core.md` §1) with the provided account | every read-only command in the references, run on the host and `tee`'d into `/workspace/evidence/` |
| **Offline artifacts** | `.app`/`.pkg` bundles, plists, `.mobileconfig`, TCC.db or BTM-dump copies, a `sysdiagnose` the operator placed under `/workspace` | plist/entitlement/signature/Mach-O inspection in the pod (`plistutil`, `sqlite3 -readonly`, `llvm-objdump-19 --macho`, `rcodesign`); no claim about runtime behaviour |

Neither path (no host, no artifact) → nothing here runs; hand back "need an in-scope Mac or its artifacts".
Any proof that changes state (a test account, an injected library, a TCC reset, a launchd job) runs on an
**operator-provisioned lab Mac** (physical, or a VM under Apple's licence terms) against fixtures you built, never on the
assessed host. Say in the hand-back which path produced each finding.

**Routing**: this skill owns the *host-resident trust boundaries* — user → admin → root → SIP/TCC/Secure Enclave.
iOS/iPadOS apps and their Keychain → `skill_ref('mobile-methodology', 'ios')`. The network side (SSH, SMB, ARD, lateral
movement) once you hold a shell → `skill_load('internal-methodology')`, `skill_ref('internal-methodology', 'remote-access')`.
Reversing a Mach-O or writing a memory-corruption exploit → `skill_load('binary-methodology')`. Electron/desktop-app
internals (asar, IPC, protocol handlers) → `skill_ref('thick-client-methodology', 'electron')`. A domain-joined Mac's
Kerberos/AD angle → `skill_load('ad-methodology')`. The MDM *server* (Jamf, Intune, Kandji) is a high-value infrastructure
asset → `skill_ref('internal-methodology', 'infra-high-value')`; this skill reviews only what the MDM *pushed to the Mac*.

## Method

1. **Baseline first** (`references/host-baseline.md`): OS build against Apple's security releases, SIP, Gatekeeper,
   FileVault, firewall, remote-access services, local accounts/sudo/PAM, trust store. Read-only, ungated.
2. **Privacy grants** (`references/tcc-privacy.md`): copy TCC.db, list sensitive grants, then ask of every grant-holder
   whether foreign code can run inside it (privilege inheritance).
3. **Secrets and rights** (`references/keychain-authorization.md`): keychain inventory by attributes only, Authorization
   Services rights, secure-token/FileVault users.
4. **Signing, entitlements, XPC** (`references/code-signing-xpc.md`): which binaries are injectable, which helpers trust
   their callers, with the injection claim proven on an owned fixture.
5. **Persistence surfaces and managed config** (`references/launchd-mdm.md`): launchd/BTM inventory, writable
   program paths, configuration profiles and PPPC policy.
6. **Join the findings**: a finding is the *chain* (grant-holder + injectable + reachable), not the individual
   flags; a flag alone is a lead.

## Using the references

| Area | Reference |
|---|---|
| Patch gap, SIP/Gatekeeper/FileVault/firewall, remote-access services, accounts, sudo/PAM, setuid files, trust store | `references/host-baseline.md` |
| TCC.db copy and query, sensitive-service list, grant-holder inheritance (DYLD, plug-ins, Electron, interpreters, Automation), Spotlight importers, PPPC limits | `references/tcc-privacy.md` |
| Keychain (file-based vs data-protection), attribute-only inventory, helpers that query for others, tool tokens and password managers, trust settings, Authorization Services rights, secure token, password-hash handling | `references/keychain-authorization.md` |
| `codesign`/`spctl` inventory, entitlement risk table, hardened runtime, DYLD and rpath dylib hijack, XPC listeners, helper caller validation, App Sandbox escapes: also open for any sandboxed app | `references/code-signing-xpc.md` |
| launchd domains and plist ownership, Background Task Management dump, login items, writable-path and app-bundle escalation, launch constraints, configuration profiles, PPPC, Platform SSO and PRT cookie routes (a browser you start, `BrowserCore` with a `PATH` `codesign`, the SSO extension's allow-lists; open on an `extensiblesso` payload) | `references/launchd-mdm.md` |

## Gate discipline

| Action | Gate kind (`rules/core.md` §2) | One-line why |
|---|---|---|
| Read-only inventory commands in the references (`csrutil status`, `spctl --status`, `codesign -d`, `launchctl print`, `profiles show`, `security dump-keychain` without `-d`) | none | recon is read-only |
| Copying a TCC.db / BTM dump / plist out for offline reading | none | a read; the copy is an evidence file |
| Retrieving a secret: `security find-generic-password -w`/`-g`, `dump-keychain -d`, reading `/var/db/dslocal` hash plists | `cred-use` once recorded, and only where the ROE allows credential collection | harvested secrets are evidence files first (`rules/core.md` §7/§8) |
| Cracking a recovered hash | `crack` — the operator's alone | `rules/core.md` §2 |
| Creating a test account, installing a fixture app/helper/job, `tccutil reset`, `launchctl bootstrap`, `defaults write`, `systemsetup -set…` | `state-change` (`state-change-own` on a registered fixture) | writes to the host; register with `record_fixture` first |
| `profiles renew`, `sfltool resetbtm`, `security delete-*`, `dscl . -delete`, `sysadminctl -deleteUser`, `security set-key-partition-list` | `destructive` | irreversible or secrets-affecting |
| Injecting code into, or messaging a privileged helper of, a non-fixture process | `state-change`; never on production helpers without explicit ROE | executes attacker-chosen code with that process's rights |
| Disabling SIP, booting recoveryOS, changing Startup Security | never on an assessed host — operator-owned lab Mac only | needs physical/recovery presence and weakens the platform |

Scoping rules:

- **Inventory attributes, not secrets.** The default output of every keychain and account command here omits secret
  material; the flags that add it (`-w`, `-g`, `-d`) are the gate above.
- **Copy before querying.** Query a copied database or plist (`sqlite3 -readonly copy.db`), never the live file.
- **Each command's first run on a host is `<tool> -h` or `man <tool>`** captured into the evidence file; flags and output
  formats move between macOS releases, so record `sw_vers`.
- **Permission errors are coverage gaps, not negatives.** A remote shell often lacks Full Disk Access; `Operation not
  permitted` on TCC.db means "not read", recorded in the hand-back, never "no grants".

## Evidence and cleanup

Run each host command from the pod as `ssh "$H" '<command>' 2>&1 | tee /workspace/evidence/<name>.txt` (`$H` = the
scoped destination; the pod-side `tee` makes the file the harness records). An SSH session has no GUI, so a command
that needs a keychain or password prompt fails there: record the failure, do not work around it. Every evidence file
starts with `echo '# host: <name>; account: <user>; sw_vers: <version/build>'` so each result carries who ran it,
where, on which build (`rules/core.md` §3). Each fixture is registered before creation (`record_fixture`), removed by
its registered command, and read back as gone (`rules/core.md` §2 "Fixtures and clean-up"). A hand-back is complete
when every table row of `references/host-baseline.md` has a value-with-command or a named coverage gap, and every
finding names its chain and its negative control.
