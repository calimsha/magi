
# AD Recon — Active Directory Enumeration & Mapping

Scope/ROE and severity caveats: see `ad-methodology`. Flag before running:
zone transfer, RID cycling, LLMNR/NBT-NS/mDNS poisoning (vs. passive analyze-only).
A full BloodHound collection contacts every computer of the domain and is a `noise` gate.

Exec/job paths for alias-only tools and the operator-provisioned tag: `references/tooling.md` § Exec-safe tool invocations. Capture/relay listeners: `references/relay-lateral-movement.md`
§ Listener Ports.

## Scope

- **Network-level service discovery** — DC-identifying port sweep (DNS/Kerberos/RPC/LDAP/SMB), DHCP offer inspection, NBT-NS/LLMNR/mDNS passive recon (Responder analyze mode — operator setup).
- **DNS** — SRV lookups (PDC/DC/GC/KDC), reverse lookups, ADIDNS record dumping (adidnsdump/bloodyAD/netexec), zone transfer checks.
- **LDAP** — anonymous vs authenticated bind, ldeep/ldapsearch/windapsearch/ldapdomaindump/NetExec modules, ntlmrelayx-through-LDAP, Invoke-PassTheCert/Schannel.
- **MS-RPC / SMB null-session** — rpcclient named pipes, RID cycling, enum4linux-ng, IOXIDResolver.
- **BloodHound** — CE collection (SharpHound v2, bloodhound-ce-python, rusthound-ce, certihound) vs legacy 4.x collectors, Cypher/saved queries, quick-win attack-path patterns.
- **Object / group enum** — PowerView + AD PowerShell module (users, computers, OUs, ACLs, trusts, forests); privileged accounts (AdminCount/AdminSDHolder, DNSAdmins, Backup Operators, Schema Admins); GPO enum + abuse-path ID; MachineAccountQuota; AD Recycle Bin/deleted-object; RODC; password policy; user-hunting for session location.
- **From a Linux foothold** — CCACHE/keytab/keyring ticket reuse, SSSD credential extraction, SSH GSSAPI abuse.

## Network-Level AD Service Discovery

Domain controllers stand out by their service ports. Sweep to find them (the XML under
`/workspace/recon/` is recorded for you when the job ends: `references/tooling.md` § Structured Output):

```bash
# -sS SYN scan, -n no name resolution, --open only show open ports
nmap -sS -n --open -p 53,88,135,137,138,139,389,445,464,636,3268,3269 -oX /workspace/recon/dc-sweep.xml <RANGE>
```

| Port | Service |
|---|---|
| 53/TCP+UDP | DNS |
| 88/TCP | Kerberos |
| 135/TCP (+UDP epmapper) | MS-RPC endpoint mapper |
| 137/TCP+UDP | NBT-NS |
| 138/UDP | NetBIOS datagram |
| 139/TCP | NetBIOS session |
| 389/TCP | LDAP |
| 445/TCP | SMB (direct-hosted; TCP-only) |
| 464/TCP+UDP | Kerberos password change |
| 636/TCP | LDAPS |
| 3268/TCP | LDAP Global Catalog |
| 3269/TCP | LDAP Global Catalog over TLS |

nmap prints an LDAP service's domain with a stray `0` at its end (`Domain: corp.local0., Site: ...` is `corp.local`).
Record a `domain` fact on any host, member or controller, that names the domain (`record_map(hosts=[{"host": "<TARGET>", "facts": ["domain=corp.local"]}])`, the DNS name first): the harness recognises the domain from it and records what is collected of it from then on. A finished nxc run records the domain from its own database.

**DHCP** — offer packets carry nameserver and domain info; `/etc/resolv.conf`
gets populated from it on UNIX-like clients. Sweep directly if you don't yet
have an assigned address:

```bash
nmap --script broadcast-dhcp-discover
```
Where NAC/802.1x/MAC filtering blocks this, fall back to passively
inspecting broadcast/multicast traffic in Wireshark.

**NBT-NS** — fallback name resolution in AD-DS, reverse-lookupable:

```bash
nbtscan -r <RANGE>        # name lookup on a range
nmblookup -A <TARGET>     # names + workgroup from an IP
```

**Passive analyze mode (Responder)** — inspecting broadcast/multicast name
resolution and Browser Service traffic without poisoning anything is
low-noise and surfaces DCs, SQL servers, workstation FQDNs, Windows
versions, and whether LLMNR/NBT-NS/mDNS/LANMAN/Browser protocols are even
enabled:

```bash
# operator-run: exec form: `skill_ref('ad-methodology', 'tooling')` § Exec-safe tool invocations
/opt/tools/Responder/venv/bin/python3 /opt/tools/Responder/Responder.py --interface <IFACE> --analyze
```
Analyze mode still binds Responder's fixed poisoner ports (UDP 137/5353/5355) and every rogue
server switched on in `Responder.conf`, and needs layer-2 adjacency: it is operator setup — hand
back the run (`references/relay-lateral-movement.md` § Listener Ports). Actually poisoning
(dropping `--analyze`) is a distinct, much louder technique — call it out separately.

## DNS

**SRV lookups** (KDC, LDAP, GC):

```bash
nslookup -type=srv _ldap._tcp.pdc._msdcs.<DOMAIN>    # PDC
nslookup -type=srv _ldap._tcp.dc._msdcs.<DOMAIN>     # DCs
nslookup -type=srv _gc._tcp.<DOMAIN>                   # Global Catalog (DC w/ extended data)
nslookup -type=srv _ldap._tcp.gc._msdcs.<DOMAIN>      # GC via the msdcs zone (equivalent)
nslookup -type=srv _kerberos._tcp.<DOMAIN>
nslookup -type=srv _kpasswd._tcp.<DOMAIN>
nslookup -type=srv _ldap._tcp.<DOMAIN>

# nmap equivalent
nmap --script dns-srv-enum --script-args dns-srv-enum.domain=<DOMAIN>
```
Nameservers are usually the DCs themselves; if unknown, find them with a
port scan on 53/TCP+UDP across the range.

**Reverse lookups** (PTR) — not always populated (reverse zones aren't mandatory):

```bash
host <TARGET>                      # forward
nslookup -type=ptr <TARGET>        # reverse
dnsrecon -r <RANGE> -n <DC_IP>     # PTR resolution across a range
```

**Zone transfer** — rarely honored; a quick, noisy check:
```bash
dig axfr @<DC_IP> <DOMAIN>
```

## AD-Integrated DNS (ADIDNS)

Any authenticated user can dump all records in the domain/forest DNS zones:

```bash
adidnsdump -u DOMAIN\\user -p password ldap://<DC_IP> -r
# or
bloodyAD --host <DC_IP> -d <DOMAIN> -u <USER> -p <PASS> get dnsDump
# or, via WMI (needs admin)
netexec smb <DC_IP> -u <USER> -p <PASS> -d <DOMAIN> -M enum_dns
```

Query a specific node:
```bash
/opt/tools/krbrelayx/venv/bin/python3 /opt/tools/krbrelayx/dnstool.py -u 'DOMAIN\user' -p 'password' --record '*' --action query <DC>
```

Zones often let any authenticated user create child DNS objects — an *abuse*
path (record injection / wildcard), not pure recon, and loud. During recon,
note whether the zone's DACL is permissive to the current principal.

**Dynamic updates (RFC 2136)** — anyone can push records via `nsupdate` unless the zone is
Secure Only (Kerberos ticket required). Confirm the zone's update-security setting.

**ADIDNS reconnaissance via named pipes/StandIn**:
```powershell
StandIn.exe --dns --limit 20
StandIn.exe --dns --forest --domain <domain> --user <user> --pass <pass>
```

## LDAP Enumeration

Metadata (naming contexts, DNS server name, Domain Functional Level) is
often readable anonymously even with anonymous *binding* disabled. Most
useful data needs an authenticated bind.

```bash
# naming contexts, anonymous
ldapsearch -H ldap://<DC_IP> -x -s base namingcontexts

# base enumeration as LDIF under recon/ (recorded for you: users, groups, computers, memberships)
ldapsearch -LLL -H ldap://<DC_IP> -x -b "DC=DOMAIN,DC=LOCAL" > /workspace/recon/<host>-ldap.ldif
ldapsearch -LLL -H ldap://<DC_IP> -x -D '<USER>@<DOMAIN>' -w '<PASS>' -b "DC=DOMAIN,DC=LOCAL" > /workspace/recon/<host>-ldap.ldif
```

**ldeep** — dumps delegations, GPOs, groups, machines, PSOs, trusts, users:
```bash
ldeep ldap -u <USER> -p <PASS> -d <DOMAIN> -s ldap://<DC_IP> all ldeep_<DOMAIN>
ldeep cache -d . -p ldeep_<DOMAIN> trusts
```

**windapsearch** — quick wins, including anonymous:
```bash
windapsearch -d <DOMAIN> -u <USER> -p <PASS> --dc <DC_IP> --module users
windapsearch --dc <DC_IP> --module users      # anonymous bind
windapsearch --dc <DC_IP> --module metadata   # anonymous bind
```

**ldapsearch-ad** — domain admins with non-expiring passwords, default and
GPO password policies, trusts, Kerberoastable accounts, in one pass:
```bash
/opt/tools/ldapsearch-ad/venv/bin/python3 /opt/tools/ldapsearch-ad/ldapsearch-ad.py --type all --server <DC_IP> --domain <DOMAIN> --username <USER> --password <PASS>
/opt/tools/ldapsearch-ad/venv/bin/python3 /opt/tools/ldapsearch-ad/ldapsearch-ad.py --type info --server <DC_IP> --domain <DOMAIN> --username <USER> --password <PASS>  # FFL/DFL/DCFL + naming contexts
```

**ldapdomaindump** — human-readable HTML output:
```bash
ldapdomaindump --user DOMAIN\\USER --password PASS --outdir ldapdomaindump <DC_IP>
```

**ntlmrelayx through relayed LDAP** — if an NTLM auth can be coerced/relayed,
dump domain users/groups/computers, ADCS templates, LAPS, and gMSA secrets
in the same pass (receiver flags in place of `<RECEIVER>`: `references/relay-lateral-movement.md`
§ Listener Ports):
```bash
ntlmrelayx.py -t ldap://<DC_IP> --dump-adcs --dump-laps --dump-gmsa <RECEIVER>
```

**Invoke-PassTheCert** — authenticate to LDAP/S via Schannel using a
certificate (PassTheCert) instead of a password/hash, then dump objects or
inbound ACEs:
```powershell
$LdapConnection = Invoke-PassTheCert-GetLDAPConnectionInstance -Server 'LDAP_IP' -Port 636 -Certificate cert.pfx
Invoke-PassTheCert -Action 'GetInboundACEs' -LdapConnection $LdapConnection -Object 'CN=target,CN=Users,DC=DOMAIN,DC=LOCAL'
```

**NetExec LDAP modules** — quick targeted lookups instead of a full dump:
```bash
nxc ldap <DC_IP> -d <DOMAIN> -u <USER> -p <PASS> -M adcs             # PKI/CAs — chains into `skill_ref('adcs-methodology', 'adcs-enumeration')`
nxc ldap <DC_IP> -d <DOMAIN> -u <USER> -p <PASS> -M subnets          # AD Sites and Services subnets
nxc ldap <DC_IP> -d <DOMAIN> -u <USER> -p <PASS> -M maq              # MachineAccountQuota
nxc ldap <DC_IP> -d <DOMAIN> -u <USER> -p <PASS> -M get-desc-users   # user description fields (frequent creds leak)
nxc ldap <DC_IP> -u guest -p '' --admin-count                        # AdminCount=1 principals
```
PowerShell equivalent for subnets: `[System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Sites.Subnets`.

`int-ldap`, which runs under `roe.depth: testing` alone, asks it of the directories in its range: the fact `directory:<port>` says `read`, `nothing given` or `not answered`.
Always test anonymous LDAP binding even though it's usually disabled — if it
works, it's enough to list users and set up ASREPRoasting (needs no
authentication).

## MS-RPC / SMB Null-Session Recon

`int-smb`, which runs under `roe.depth: testing` alone, asks each file service of its range what a null
session and the guest are given: the facts `smb-shares:<identity>` and `password-policy`. Ask again only what they leave open (`not answered`, `not told`).

RPC over SMB (445, `IPC$`) exposes named pipes to NULL sessions:

| Pipe | Use |
|---|---|
| `\pipe\lsarpc` | privileges, trusts, SIDs, policies (LSA) |
| `\pipe\samr` | domain users/groups via local SAM (pre-Win10-Anniversary) |
| `\pipe\svcctl` | remote service create/start/stop (psexec/smbexec-style exec) |
| `\pipe\atsvc` | remote scheduled tasks (atexec-style exec) |
| `\pipe\epmapper` | DCOM/WMI/MMC — wmiexec/dcomexec-style exec |

**rpcclient** for recon through these pipes (NULL session: `-U "" -N`) — an
interactive prompt: run it in a session (`session_open` + `session_send`):
```bash
rpcclient -U "" -N <TARGET>
# lsaquery              -> domain name + SID
# enumalsgroups builtin -> local groups + RIDs
# queryaliasmem <RID>   -> local group members (SIDs)
# lookupsids <SID>      -> SID to name
# enumdomusers          -> list users
# enumdomgroups         -> list groups
# queryuser <rid/name>  -> user info
# querygroupmem <rid>   -> group members
# getdompwinfo          -> password policy
```

**epmapper service discovery** (135/TCP or 593/TCP for RPC-over-HTTP):
```bash
rpcdump.py -port 135 <TARGET>
```

**RID cycling** — every principal's SID is `S-1-5-21-<domain>-<RID>` with sequential RIDs;
brute-forcing a range (classically 500–1500) and resolving each enumerates users/groups/machines
even from a NULL session. Loud in proportion to range size — flag before a large sweep.
```bash
netexec smb <TARGET> -u guest -p '' --rid-brute 10000 --log rid-brute.txt
lookupsid.py -no-pass 'guest@<DOMAIN>' 20000
```

**enum4linux-ng** wraps the above (LDAP, NBT-NS, MS-RPC, shares, policies) into one pass:
```bash
enum4linux-ng -A -oJ /workspace/recon/<host>-e4l <TARGET>   # everything except RID cycling (JSON: <host>-e4l.json)
enum4linux-ng <TARGET> -R       # add RID cycling
enum4linux-ng -P -u <USER> -p <PASS> <DC_IP>   # password policy specifically
```

**smbmap** — each share's read/write access for the identity it ran as (null session `-u '' -p ''`):
```bash
smbmap -H <TARGET> -u <USER> -p <PASS> --csv /workspace/recon/<host>-smb.csv
```

**IOXIDResolver / DCOM OXID resolution** — an anonymous DCE-RPC call to `IObjectExporter`
enumerates every network interface (incl. internal/IPv6) bound on a target, no credentials:
```bash
python IOXIDResolver-ng.py -t <TARGET>          # not in the image: operator-provisioned
nxc smb <TARGET> -u <USER> -p <PASS> -M ioxidresolver   # installed alternative (NetExec module)
```

**Netlogon (MS-NRPC) unauthenticated validation** — `DsrGetDcNameEx2` with no auth confirms
whether a candidate username/computer name exists:
```bash
python3 nauth.py -t <TARGET> -u users_file.txt -f computers_file.txt   # not in the image: operator-provisioned
```
