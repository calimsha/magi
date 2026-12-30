# Windows Evasion — Execution Policy, On-Disk Hygiene & the Gated Tier

AppLocker/CLM bypass, on-disk PE hygiene and cloud-detonation evasion, ASR rules, the gated AV-disablement fallback, and EDR-tampering/BYOVD. Hub: `references/windows-evasion.md`.

## AppLocker / CLM bypass

**AppLocker** restricts executables/scripts/DLLs by path, hash, or publisher. **Constrained Language Mode (CLM)** is PowerShell's lockdown blocking .NET interop, COM, and Add-Type (triggered by AppLocker/WDAC script rules). Both block payloads without being AV.

### Detect

```powershell
# AppLocker rules in effect
Get-AppLockerPolicy -Effective | Select -ExpandProperty RuleCollections

# Current PS language mode (FullLanguage = unrestricted, ConstrainedLanguage = locked)
$ExecutionContext.SessionState.LanguageMode
```

### Bypass AppLocker

- **Writable allowed paths** — default rules allow `C:\Windows\*`; `C:\Windows\Tasks\`,
  `C:\Windows\Temp\`, and `C:\Windows\Tracing\` are user-writable. Copy your payload there.
- **LOLBin proxies** (`references/windows-evasion-loaders.md` § LOLBin execution proxies) — `msbuild`, `installutil`, `regsvr32`, `mshta` are
  Microsoft-signed and typically in allowed paths.
- **DLL execution** — if DLL rules aren't enforced (default): `rundll32 payload.dll,Run`

### Bypass CLM

- **PowerShell v2** — `powershell.exe -v 2 -ep bypass` runs without CLM (no AMSI either);
  only where the Windows PowerShell 2.0 optional feature is present (check first:
  Microsoft removed it
  from Windows 11 24H2 releases since August 2025 and Server 2025 since September 2025).
- **PowerShx / PowerShdll** — run PowerShell through `rundll32`:
  `rundll32 PowerShdll.dll,main -e "IEX(...)"` (executes in FullLanguage, bypasses CLM).
- **MSBuild inline C#** — arbitrary code execution without PowerShell at all.
- **Custom runspace** — host your own PowerShell runspace (C# or via execute-assembly) to
  get FullLanguage mode outside the constrained host process.
- **Lockdown check in memory** — from native code already in the PowerShell process, test whether patching
  `SystemPolicy.GetSystemLockdownPolicy` gives a new runspace `FullLanguage`; use a disposable process.

## WDAC and signed-application bypasses

**Assumption:** a policy that trusts a publisher runs only that publisher's code.
**Signal:** App Control for Business (WDAC) enforces user mode, and a signed application that interprets files it does not verify is allowed: an Electron application above all.
**Where:** a per-user install (`%LOCALAPPDATA%`), or a copy: a publisher rule follows the signature, not the path.
**Test:** read-only first; elevated on Windows 11 22H2 and later, `CiTool.exe --list-policies` names the policies:

```powershell
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard | Select-Object *CodeIntegrityPolicyEnforcementStatus   # 0 off, 1 audit, 2 enforced
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational';Id=3076,3077} -MaxEvents 20   # 3076 audit, 3077 blocked
Get-ChildItem $env:LOCALAPPDATA,$env:ProgramFiles -Recurse -Filter app.asar -ErrorAction SilentlyContinue | Select-Object FullName
```

Run an unsigned canary program: it must be blocked, or there is nothing to bypass. Then read the application's fuses (`skill_ref('thick-client-methodology', 'electron')` § Fuses and ASAR integrity), copy its directory to one you own (`state-change`), and in the copy replace the main script with one that writes a canary file. Delete the copy afterwards.
**Proof:** the canary, written by the signed executable, while the unsigned program is still blocked.
**Not it:** audit mode; a script run where only executables are covered; JavaScript alone when the claim is native code: loading an unsigned `.node` or DLL is a second test, which the policy may block.
**Siblings:** signed `.node` modules with useful exports; a public V8 bug for the exact Chromium version the application bundles; under AppLocker without DLL rules, test whether an assembly runs through `installutil` or `regasm`. Compare the allowed binaries with Microsoft's recommended block rules; test first whether the policy merged them.

## Component downgrade (Windows Update / component store)

**Assumption:** a patched host keeps its patched components, and VBS locked in UEFI cannot be turned off from Windows.
**Signal:** administrator; VBS or PPL is what stops you; `Mandatory` is absent or `0` under `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`.
**Where:** the Windows Update servicing path, which an administrator can point at older signed files: `securekernel.exe`, `ci.dll`, `ntoskrnl.exe`, the Credential Guard and PPL components.
**Test:** on the client, read-only:

```powershell
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning   # 2 = VBS running
reg query HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard
(Get-Item C:\Windows\System32\ci.dll,C:\Windows\System32\securekernel.exe,C:\Windows\System32\ntoskrnl.exe).VersionInfo | Select-Object FileName,FileVersionRaw
```

The downgrade itself runs on an owned VM of the client's build, with a snapshot ([WindowsDowndate](https://github.com/SafeBreach-Labs/WindowsDowndate), operator-provisioned). It takes a reboot, leaves the host open to every bug the older file has, and may stop it from booting. On a client host it is `destructive`: only if the operator approves it, with a full backup and the original files to put back.
**Proof:** after the reboot the file version is the older one and `VirtualizationBasedSecurityStatus` is no longer `2`, or an old Credential Guard or PPL exploit works again. Revert the snapshot and read the versions back. Repeat with `Mandatory` at `1` before recommending it.
**Not it:** VBS off by policy or for want of hardware; an uninstalled update; a component version that only looks old: compare with a clean host of the same build.
**Siblings:** one older service DLL or `svchost.exe` (`references/windows-cred-stores.md` § PPL bypass for administrators); Defender's older `KslD.sys`, below.

## Disable AV — the loud, gated fallback

Only when a **binary must land on disk** (the Ligolo-ng agent, chisel client, PEAS, an operator
implant EXE) fall back to disabling AV: identify what's running
(`references/windows-discovery.md` → AV/EDR Identification), then disable it
(`references/windows-av-disablement.md` → Defender / third-party AV disablement, or a path
exclusion) — after verifying the effective protection state there (a Tamper Protection
registry write is not a bypass). That needs local admin and is **loud and
state-changing**: flag it and get operator sign-off first (per `skill_load('internal-methodology')`
§ "Actions Worth Flagging" and the privesc references' noise rules). The same applies
before an operator's implant lands.

Quick-reference (full detail in `references/windows-av-disablement.md`):

| Action | Requires | Command |
|---|---|---|
| Exclusion path | Local admin | `Add-MpPreference -ExclusionPath "C:\Windows\Temp"` |
| Disable real-time | Local admin | `Set-MpPreference -DisableRealtimeMonitoring $true` |
| Disable Tamper Protection | SYSTEM + verified off afterwards | `reg add "HKLM\...\Windows Defender\Features" /v TamperProtection /t REG_DWORD /d 0 /f` — then re-check `Get-MpComputerStatus` (the write alone proves nothing) |
| Remove definitions | Local admin | `& "C:\ProgramData\...\MpCmdRun.exe" -RemoveDefinitions -All` |

**Prefer exclusions over full disablement** — an exclusion for your staging path is
quieter than killing Defender entirely and survives reboots.

## On-disk hygiene & detonation evasion

When a binary must land on disk, static signature, SOC triage, and cloud detonation decide whether it survives:

**PE metadata is the loudest thing you ship** — what triage sees at first glance:

- **PDB path** — a compiled-on-your-box binary embeds the debug directory's
  RSDS path (e.g. `C:\Users\kali\projects\loader\Release\loader.pdb`).
  Strip the debug directory post-build (`pefile`: zero `IMAGE_DIRECTORY_ENTRY_DEBUG`) or link with `/PDBALTPATH:%_PDB%`.
- **Rich header + timestamps** — compiler fingerprint + build time; corroborating, not separately alerting.
- **Version resources + icon** — add a plausible version block/company/icon (Resource Hacker, `pefile`/`rcedit`).
- **Signing** — self-signed certs don't fool Defender, but they *do*
  change the first-glance verdict in some triage tooling; stolen/misissued
  code-signing certs are an entirely different (and usually out-of-scope)
  game.

**Defender cloud detonation (MAPS / block at first sight).** With cloud protection on, an unknown unsigned binary is held and sandboxed for a verdict:

- **Sleep defeats detonation** — a payload that idles before acting outlasts the analysis window and the verdict times out; combine with a *plausible idle* (a service stub waiting on an event, not a bare `Sleep`).
- **Sandbox-awareness checks** gate the malicious path: uptime (`GetTickCount64` — fresh-boot values mean sandbox), CPU count, recent user files in `%USERPROFILE%`, mouse movement. Some sandboxes patch the clock — cross-check `GetTickCount64` vs `QueryUnbiasedInterruptTime`; disagreement = hooked clock = sandbox.
- **High entropy** (donut `entropy=3`) reads as packed to ML heuristics — sometimes an unpacked, boring-looking binary is quieter.

**ASR rules.** Attack Surface Reduction rules block many of the LOLBin
tricks above (rundll32-JS/VBS, Office-macro spawn, psexec-style
credential dumping shapes) *even with Defender otherwise passive*. Check
what's enforced before blaming your technique:
```powershell
Get-MpPreference | Select-Object EnableControlledFolderAccess, AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions
```
Each ASR rule covers a specific behavior shape — the bypass is picking a
primitive the rule doesn't describe (e.g., the JS-via-rundll32 rule doesn't
cover `msbuild` inline tasks).

## EDR agent tampering & BYOVD — the last resort, flagged tier

**Everything in this section is loud, hard to reverse, IR-triggering, and
frequently an explicit ROE exclusion — surface it to the operator and get
sign-off *before* touching any of it** (the spine's *Actions Worth
Flagging*; on most client engagements the answer will be "don't").

- **Agent/service tampering** — stopping or uninstalling the EDR agent.
  Modern agents self-protect through kernel callbacks: the stop attempt
  itself is a high-severity alert on the vendor console. This doesn't
  evade the EDR; it pages the people behind it.
- **BYOVD (bring-your-own-vulnerable-driver)** — load a legitimately
  *signed but vulnerable* driver (Dell `dbutil` CVE-2021-21551, MSI
  Afterburner `RTCore64.sys`, Gigabyte `gdrv.sys`), then use its
  kernel-read/write primitive from a userland process to either strip the
  EDR's kernel callbacks or install WFP filters blocking the sensor's
  cloud telemetry (the public `EDRSilencer` pattern). Detection: the
  driver load itself (Sysmon EID 6, Defender's vulnerable-driver
  blocklist — HVCI blocks many known ones before you start). Success
  degrades the agent's *telemetry*, not the kernel callbacks' visibility —
  and the sensor going quiet is itself a monitored event on mature
  deployments.
- **Defender's own older `KslD.sys`** — a signed driver already on the host whose memory read ignores PPL.
  Microsoft's blocklist is written for other vendors' drivers, so test whether it covers this one.
  Read-only: `Get-Item C:\Windows\System32\drivers\KslD.sys,C:\Windows\System32\drivers\wd\KslD.sys | Select-Object FullName,Length`
  (the older copy is about 333 KB, the current one about 82 KB) and
  `reg query HKLM\SYSTEM\CurrentControlSet\Services\KslD`. With both present, an administrator points `ImagePath` at the
  older file, sets `AllowedProcessName` to the NT path of their own program and restarts the service (`state-change`,
  after sign-off; an owned VM of the same build first). Record both values, then stop the service, restore them, start it
  and read them back. **Proof:** a read of a canary in your own process through the driver, then the LSASS dump if
  approved. **Not it:** a missing older file; a driver that loads but refuses the read. Credential Guard still keeps the
  secrets it isolates.
- **When it *is* the play**: engagements explicitly scoping "evade EDR X" (purple-team sensor validation, EDR product assessment). Otherwise the tradecraft above is what serves the report.
