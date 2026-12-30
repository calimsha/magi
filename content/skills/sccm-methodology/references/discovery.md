# SCCM/MECM — Site Discovery

Which servers run SCCM/MECM and which roles each holds, read from the directory, SMB and a client. Nothing here
registers a device, relays or takes a secret: that is `references/sccm-recon-creds.md`. Scope/ROE and severity caveats:
see `sccm-methodology`.

Key roles: **Primary Site Server** (3-character site code), **Distribution Point (DP)**
(packages/OS images over SMB/HTTP), **Management Point (MP)** (client policy endpoint),
**SMS Provider** (WMI + AdminService REST API), **Site Database** (MSSQL), optional **CAS** above
multiple primary sites. Discover roles via LDAP/SMB first; LDAP `intellimirrorSCP` (PXE), site servers and the WSUS
registry: `skill_ref('ad-methodology', 'recon')`, `skill_ref('ad-methodology', 'recon-objects')`.

## Enumeration

[SCCMHunter](https://github.com/garrettfoster13/sccmhunter) maps SCCM assets from an
authenticated LDAP/SMB position — site codes, CAS vs primary, SMB signing, roles, WSUS/MSSQL
alongside:

```bash
/opt/tools/sccmhunter/venv/bin/python3 /opt/tools/sccmhunter/sccmhunter.py find -u user -p 'P@ssw0rd' -dc-ip 10.10.10.10 -d lab.lan
/opt/tools/sccmhunter/venv/bin/python3 /opt/tools/sccmhunter/sccmhunter.py smb -u user -p 'P@ssw0rd' -d lab.lan -dc-ip 10.10.10.10
/opt/tools/sccmhunter/venv/bin/python3 /opt/tools/sccmhunter/sccmhunter.py show -all
/opt/tools/sccmhunter/venv/bin/python3 /opt/tools/sccmhunter/sccmhunter.py show -siteservers
```

From a Windows client, WMI/SharpSCCM reveal local site info without any
special privilege:

```powershell
Get-WmiObject -Class SMS_Authority -Namespace root\CCM
SharpSCCM.exe local site-info
Get-CimInstance -Namespace root\ccm -ClassName SMS_Client   # ClientVersion hints at the site build
```

Without any SCCM right, the ACL of `CN=System Management,CN=System,<base DN>` names the computer accounts with
full control over the container: those are site servers (`sccmhunter.py find` reads it).

Admin and special-account enumeration needs administrative rights over the
MP's WMI database:

```powershell
SharpSCCM.exe get class-instances SMS_ADMIN          # SCCM admin users
SharpSCCM.exe get class-instances SMS_SCI_Reserved    # special/service accounts
```
