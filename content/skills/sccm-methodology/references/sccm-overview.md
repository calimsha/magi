# SCCM/MECM Deployment Abuse — Overview & Misconfiguration Manager Mapping

Scope/ROE and severity caveats: see `sccm-methodology`. File-specific:
deployment/management infra pushes software/scripts/config to many endpoints on
command, so abuse has a large, hard-to-reverse blast radius — a single
deployment/patch/push can touch every machine in a collection at once, and undo
means chasing a rollout across a fleet. Confirm authorization and a defined
blast-radius boundary (a specific collection, not "all systems") before anything
beyond credential extraction and read-only enum, and follow the tool's cleanup step.

Exec/job paths for alias-only tools and the operator-provisioned tag: `skill_ref('ad-methodology', 'tooling')` § Exec-safe tool invocations. Every ntlmrelayx line of this skill takes a receiver set (`<SMB_RECEIVER>`,
`<HTTP_RECEIVER>`, `<SOCKS>`) from `skill_ref('ad-methodology', 'relay-lateral-movement')` § Listener Ports — coerced
machine auth arrives over SMB: book 445 where the victim reaches the pod directly, else its receiver sits behind a pivot.

## Scope

- **SCCM/MECM** — site topology/role enum, Network Access Account + secret-policy extraction (SharpSCCM/SCCMSecrets.py/sccmwtf), locally cached DPAPI secrets, site-DB SC_UserAccount decryption (mimikatz/SQLRecon), PXE boot-media credential recovery (PXEThief/pxethiefy), Distribution Point content-library looting (CMLoot/cmloot.py/sccm-http-looter), client-push-account NTLM coercion + relay, application/script/CMPivot deployment abuse (MalSCCM/SharpSCCM/PowerSCCM/sccmhunter), AdminService API abuse, MSSQL/SMB/AdminService relay for site + hierarchy takeover, CcmExec session-hijack persistence (CcmPwn).
- **MDT** — locating the server (WDS `intellimirrorSCP` in LDAP, share remark, Tattoo key and `Unattend.xml` on a deployed host), Bootstrap.ini/CustomSettings.ini deployment-share credential harvesting, the Lite Touch boot image over unauthenticated TFTP (`wtftp`), the monitoring service's unauthenticated XXE on 9800/9801 (file read out of band, coercion of the service's account).
- **SCOM** — RunAs credential decryption (OperationsManager DB, registry, policy cache), rogue-agent-enrollment credential recovery (SharpSCOM/SCOMDecrypt).
- **WSUS** — malicious signed-binary patch creation + push (SharpWSUS); the ADCS→WSUS TLS-MITM chain when a Server-Auth+SAN template exists (ESC17, `skill_ref('adcs-methodology', 'adcs-ca-acl')` § ESC17 — Server-Auth EKU + Enrollee Supplies Subject).
- **Intune** — the cloud deployment lane, and on hybrid estates a way back into AD. Device and tenant escalation (scripts, Win32 apps, compliance policy) is `skill_ref('cloud-azure-methodology', 'ca-device-bypass')`. A certificate connector or NDES role beside the CA: `skill_ref('adcs-methodology', 'adcs-machine-enrollee')` § A connector that enrols for the cloud.

## Misconfiguration Manager technique mapping

SCCM/MECM technique IDs below are from
[subat0mik/Misconfiguration-Manager](https://github.com/subat0mik/Misconfiguration-Manager)
(`attack-techniques/<CLASS>/<ID>/*_description.md`, branch `main`). The repo also has a COERCE
class for coercion primitives.

| MCM ID | Official title | Section |
|---|---|---|
| RECON-1 | Enumerate SCCM site information via LDAP | `sccmhunter.py find`: `references/discovery.md` § Enumeration |
| RECON-2 | Enumerate SCCM roles via SMB | `sccmhunter.py smb` / `show`: `references/discovery.md` § Enumeration |
| RECON-3 | Enumerate SCCM roles via HTTP | `sccmhunter.py http`: `references/sccm-recon-creds.md` § Network Access Account & Secret-Policy Credential Extraction |
| RECON-4 | Query client devices via CMPivot | `references/sccm-takeover-elevate.md` § AdminService API & CMPivot Abuse |
| RECON-5 | Locate users via SMS Provider | `get primary-users`: `references/sccm-takeover-elevate.md` § Application & Script Deployment Abuse; `get_puser` shell: `references/sccm-takeover-elevate.md` § AdminService API & CMPivot Abuse |
| RECON-6 | Enumerate SCCM roles via the SMB named pipe winreg | `sccmhunter.py smb` (roles read over the winreg pipe): `references/discovery.md` § Enumeration |
| RECON-7 | Enumerate SCCM site information via local files | `SharpSCCM.exe local site-info`, `SMS_Authority`: `references/discovery.md` § Enumeration |
| CRED-1 | Retrieve secrets from PXE boot media | `references/sccm-recon-creds.md` § PXE Boot Media Credential Recovery |
| CRED-2 | Request computer policy and deobfuscate secrets | `references/sccm-recon-creds.md` § Network Access Account & Secret-Policy Credential Extraction |
| CRED-3 | Dump currently deployed secrets via WMI | `-m wmi`: `references/sccm-recon-creds.md` § Locally Cached Secret Extraction |
| CRED-4 | Retrieve legacy secrets from the CIM repository | `-m disk` / SharpDPAPI `OBJECTS.DATA`, `sccmhunter dpapi -both`: `references/sccm-recon-creds.md` § Locally Cached Secret Extraction |
| CRED-5 | Dump credentials from the site database | `SC_UserAccount`: `references/sccm-recon-creds.md` § Site Database Credential Extraction |
| CRED-6 | Loot domain credentials, SSH keys and more from DPs and site-server shares | `references/sccm-recon-creds.md` § Distribution Point / Content Library Looting |
| CRED-7 | Retrieve credentials via AdminService API | `script` / `backup`: `references/sccm-takeover-elevate.md` § AdminService API & CMPivot Abuse |
| CRED-8 | Extract SCCM policy credentials by coercing and relaying MP NTLM authentication | NAA relay (`--sccm-policies`): `references/sccm-recon-creds.md` § Network Access Account & Secret-Policy Credential Extraction; `references/sccm-takeover-elevate.md` § Client Push Account Coercion & Relay |
| ELEVATE-1 | NTLM relay site server to SMB on site systems | SMB relay → `smbexec.py` / `secretsdump.py`: `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| ELEVATE-2 | NTLM relay via automatic client push installation | `references/sccm-takeover-elevate.md` § Client Push Account Coercion & Relay; auto-push trigger: `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| ELEVATE-3 | Coerce NTLM relay via client push + AD System Discovery | `invoke client-push` without `--as-admin`: `references/sccm-takeover-elevate.md` § Client Push Account Coercion & Relay |
| ELEVATE-4 | Distribution Point takeover via PXE boot spoofing | `references/sccm-recon-creds.md` § PXE Boot Media Credential Recovery |
| ELEVATE-5 | Distribution Point takeover via OSD media recovery | `references/sccm-recon-creds.md` § PXE Boot Media Credential Recovery |
| ELEVATE-6 | Local privilege escalation via writable `ccmcache` package replacement | `references/sccm-client-persistence.md` § Writable client cache |
| EXEC-1 | Application deployment | `references/sccm-takeover-elevate.md` § Application & Script Deployment Abuse |
| EXEC-2 | PowerShell script execution | `exec -s`, PowerSCCM `PowerShellB64`: `references/sccm-takeover-elevate.md` § Application & Script Deployment Abuse; AdminService `script`: `references/sccm-takeover-elevate.md` § AdminService API & CMPivot Abuse |
| TAKEOVER-1 | Hierarchy takeover via NTLM coercion and relay to MSSQL on remote site database | `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| TAKEOVER-2 | Hierarchy takeover via NTLM coercion and relay to SMB on remote site database | `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| TAKEOVER-3 | Hierarchy takeover via NTLM coercion and relay to HTTP on AD CS | `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| TAKEOVER-4 | Hierarchy takeover via NTLM coercion and relay from CAS to origin primary site server | `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| TAKEOVER-5 | Hierarchy takeover via NTLM coercion and relay to AdminService on remote SMS Provider | `sccmhunter relay` / `--adminservice` fork: `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| TAKEOVER-6 | Hierarchy takeover via NTLM coercion and relay to SMB on remote SMS Provider | `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| TAKEOVER-7 | Hierarchy takeover via NTLM coercion and relay to SMB between primary and passive site servers | passive → active: `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| TAKEOVER-8 | Hierarchy takeover via NTLM coercion and relay HTTP to LDAP on domain controller | `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| TAKEOVER-9 | Site database takeover via SQL Server linked-server abuse from a third-party system | `references/sccm-takeover-elevate.md` § Site & Hierarchy Takeover |
| COERCE-1 | NTLM coercion leveraging CMPivot queries | `references/sccm-takeover-elevate.md` § AdminService API & CMPivot Abuse |
| COERCE-2 | NTLM coercion of currently logged on users via AppDomainManager injection | `references/sccm-client-persistence.md` § CcmExec Session-Hijack Persistence |
