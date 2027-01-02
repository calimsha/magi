# Windows Host Discovery — Low-Privilege Stage, App Configs & Host Gathering

Starts at the first foothold: everything here runs low-privilege unless noted. Gathers what the host is worth and where to spend elevation effort.

**Family boundary**: `references/windows-privesc.md` covers getting to
admin — the **Low-Privilege Host Discovery** stage here runs *before* that; the
elevation-gated harvesting in `references/windows-cred-stores.md` runs *after* it.
The `references/windows-persistence-*` references cover maintaining re-entry —
this reference does not plant persistence, and close-out is `references/windows-cleanup.md`.
Credential hunting in `references/windows-privesc.md` is about finding
creds to escalate with (pre-elevation); harvesting in `references/windows-cred-stores.md`
is about dumping everything once elevated, for lateral movement and
reporting. AD-specific credential attacks live in `ad-methodology`: DCSync and NTDS.dit in
`skill_ref('ad-methodology', 'credential-access-ntds')`, Kerberoasting in `skill_ref('ad-methodology', 'kerberos')`,
DPAPI domain backup key, cached DCC2 and LSASS on PPL/Credential-Guard hosts in
`skill_ref('ad-methodology', 'credential-access-dpapi-lsass')`.

## Contents

- **Low-Privilege Host Discovery** (any foothold — no admin needed)
- **Installed Application Configs** (review before any cracking — low-priv readable where the app allows)
- **Host Gathering** (full situational awareness)

## Low-Privilege Host Discovery

Run this first, from any shell — it decides what the host is worth and where to
spend elevation effort. Everything here is readable without admin unless noted:

```cmd
whoami /all & whoami /priv & whoami /groups   :: identity, enabled privileges, group SIDs
hostname & systeminfo                         :: host role, OS build/patch level, domain membership
ipconfig /all & route print & arp -a          :: network position
```
```cmd
:: Sockets — BOTH directions of interest: LISTENING (incl. loopback-only services
:: that never appear in an Established view) and ESTABLISHED (live sessions/pivots)
netstat -ano                                  :: all states, with PIDs
```
```powershell
Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,State,OwningProcess,OwningProcessName |
  Sort-Object State,LocalPort                 # filter State -eq 'Listen' for listeners, -eq 'Established' for sessions
Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess
```
Loopback-only listeners (127.0.0.1:PORT) are often the interesting ones — local
admin panels, DB instances, message queues bound to localhost that a remote scan
never sees.

```cmd
::: Installed software — WMIC is removed on Win11 24H2+/Server 2025; use CIM/registry instead:
```
```powershell
# Registry inventory (read-only). Not Win32_Product: it triggers Windows Installer consistency checks/repairs.
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,
                HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
  Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation | Sort-Object DisplayName
```
```cmd
sc query state= all                           :: service inventory (config state; see Host Gathering for runtime-vs-config)
schtasks /query /fo LIST /v                   :: scheduled tasks and their run-as context
net share; net use                            :: shares and mapped drives
netsh advfirewall show allprofiles            :: firewall posture
set                                           :: environment variables (proxy, app config paths)
```
```powershell
Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState   :: AV product
```

Host role: combine the above with the listening sockets — a box running a mail,
web, backup or VPN server process (see Installed Application Configs) plus its
listener is a server; feed what you find into the service references
(the `databases-*` references of `skill_load('internal-methodology')`, plus `skill_ref('internal-methodology', 'middleware')`,
`skill_ref('internal-methodology', 'remote-access')`, `skill_ref('internal-methodology', 'file-services')`, `skill_ref('internal-methodology', 'misc-services')`) and, on a domain-joined
host, `skill_ref('ad-methodology', 'recon')`.

## Installed Application Configs (review before any cracking)

Before brute-forcing anything on this host, read the configs and binaries of the
applications the discovery stage just surfaced — a mail/web/backup/VPN server or an
admin tool almost always holds the exact credential a crack would find:

1. **Identify the apps**: the installed-software list, running processes
   (`Get-Process | Select Id,ProcessName,Path`), and the listening sockets together
   name the host's roles (mail, web, backup, VPN, DB, monitoring agent, remote-admin
   tool — mRemoteNG/RDCMan/PuTTY/WinSCP/FileZilla/KeePass are credential stores).
2. **Read their configs** from the `InstallLocation`s — grep for secrets:
   ```powershell
   Get-ChildItem 'C:\Program Files\<Product>\','C:\Program Files (x86)\<Product>\' -Recurse -Include *.xml,*.config,*.ini,*.json,*.yml,*.env -ErrorAction SilentlyContinue |
     Select-String -Pattern 'password|passwd|pwd|secret|api[_-]?key|connectionstring|token' |
     Select-Object Path,LineNumber,Line
   ```
   Configs of server products (mail/web/backup/VPN agents) routinely embed service
   account passwords, API keys, or the key that encrypts the rest of the config.
3. **Review the binaries** for hardcoded keys: `strings` on the exe/DLLs; .NET
   assemblies decompile with ILSpy-class tooling
   (`skill_ref('thick-client-methodology', 'decompile')`) — a hardcoded crypto key in
   the binary decrypts its config file.
4. **Decrypt at-rest secrets by mirroring the app's own decrypt path** (key in its
   config, blob in its data dir — same pattern as `skill_ref('linux-host-methodology', 'linux-cred-stores')` §
   Encrypted-at-Rest Secrets). Known shapes: mRemoteNG `config.xml` (its own 3DES
   scheme + optional master password), RDCMan `.rdg` files (DPAPI), FileZilla
   `sitemanager.xml`, WinSCP/PuTTY saved sessions in the registry, OpenVPN `.ovpn`,
   backup-agent configs (Veeam & co. hold service credentials).
5. **Credential Manager / vault** (elevation-gated): `cmdkey /list` shows saved
   targets; blobs live under `%LOCALAPPDATA%\Microsoft\Vault\<GUID>\` and
   masterkeys under `%APPDATA%\Microsoft\Protect\<SID>\`. As SYSTEM, decrypt any
   user's blobs with the **domain backup key** pulled from a DC — full workflow in
   `skill_ref('ad-methodology', 'credential-access-dpapi-lsass')` § DPAPI domain backup key (SharpDPAPI
   `backupkey`, donpapi/dploot, `dpapi.py`). Low-priv, you can only use your own
   session's unlocked vault.

Only after the configs are read do you spend attempts cracking anything — and then
against owned/test accounts first (`skill_ref('internal-methodology', 'default-creds')`).

## Windows Recall store (Copilot+)

**Assumption:** a user's Recall history is either absent or a file anyone with the disk can read.
**Signal:** `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}\` exists, with `ukg.db`, `ImageStore\` and `SemanticTextStore.sidb`.
**Where:** Copilot+ PCs only. The user opts in; on managed devices the feature is removed unless policy allows it.
**Test:** read-only, as the user; elevated, `Dism /Online /Get-FeatureInfo /FeatureName:Recall` gives the feature's state:

```powershell
Get-ChildItem "$env:LOCALAPPDATA\CoreAIPlatform.00\UKP" -Recurse -Depth 1 -ErrorAction SilentlyContinue
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI   # and HKCU: AllowRecallEnablement, DisableAIDataAnalysis, AllowRecallExport, the SetDeny…ForRecall lists
```

Copy `ukg.db` with its `-wal` and `-shm` files and read the first 16 bytes. `SQLite format 3` is a store of a 2024 preview build: open the copy with `sqlite3 -readonly`, list `.tables`, and match the image tokens of `WindowCapture` to the files of `ImageStore`. Anything else is a released build, whose store is encrypted with keys held by the TPM and a VBS enclave: do not spend time on it offline.
**Proof:** preview build: a window title and its snapshot. Released build: that Recall saves snapshots here, since when, and what the deny lists leave out; the content opens only in the user's session after Windows Hello, which is theirs to do.
**Not it:** Timeline's `ActivitiesCache.db`; a missing store, since turning the policy off deletes snapshots; a gap in time, since private browsing, filtered applications and a pause leave one.
**Siblings:** an export the user made (`AllowRecallExport`), encrypted under their export code: look for the code next to it.

## Host Gathering

### System Identity

```cmd
systeminfo
hostname
whoami /all
```

### Network Position

```cmd
ipconfig /all
route print
arp -a
netstat -ano
```

```powershell
Get-NetNeighbor
Get-NetRoute
Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,State,RemoteAddress,RemotePort,OwningProcess | Sort-Object State,LocalPort   :: State 'Listen' = local listeners (incl. loopback-only), 'Established' = live sessions
```

Record each address of the host's own interfaces in its `addresses` (`record_map`), the prefix length allowed. A gateway,
a neighbour or a name server is another machine: a fact of this host names it.

### Domain Context

```cmd
systeminfo | findstr /i "Domain"
nltest /dclist:
net group "Domain Admins" /domain
net group "Enterprise Admins" /domain
net user %USERNAME% /domain
```

```powershell
[System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
```

### Running Services and Processes

A service's `StartMode` — or its registry `Start` value (`Disabled`/`Manual`) — is
configuration, not runtime state: it says how the service is set to start, not whether it
is running now. Confirm against the process list and listening sockets before dismissing a
service as off, and record the observed state (running process / listening socket, with its
PID) in the finding, not just the configured value:

```cmd
tasklist /svc
sc query state= all
netstat -ano
```

```powershell
Get-Process | Select-Object Id,ProcessName,Path | Sort-Object ProcessName
Get-CimInstance Win32_Service | Select-Object Name,State,ProcessId,StartMode
Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name,DisplayName
```

### Installed Software

```powershell
Get-CimInstance Win32_Product | Select-Object Name,Version,Vendor
```
```powershell
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* |
  Select-Object DisplayName,DisplayVersion,Publisher | Sort-Object DisplayName
Get-ItemProperty HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
  Select-Object DisplayName,DisplayVersion,Publisher | Sort-Object DisplayName
```

### Shares

```cmd
net share
net use
```

```powershell
Get-SmbShare
Get-SmbConnection
```

### AV / EDR Identification

```powershell
Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState
sc query WinDefend
Get-MpComputerStatus
```

```cmd
:: Check for common EDR processes
tasklist /fi "imagename eq MsSense.exe"
tasklist /fi "imagename eq CSFalconService.exe"
tasklist /fi "imagename eq SentinelAgent.exe"
tasklist /fi "imagename eq CylanceSvc.exe"
```

### Environment Variables

```cmd
set
```

```powershell
Get-ChildItem Env: | Sort-Object Name
```

### Firewall

```cmd
netsh advfirewall show allprofiles
netsh advfirewall firewall show rule name=all
```

```powershell
Get-NetFirewallRule | Where-Object {$_.Enabled -eq 'True'} | Select-Object DisplayName,Direction,Action
```
