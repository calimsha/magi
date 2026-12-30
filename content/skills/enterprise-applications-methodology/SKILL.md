---
name: enterprise-applications-methodology
description: "SAP NetWeaver, VoIP/SIP/PBX, z/OS (RACF, CICS) and IBM i assessment: discovery, access matrix, read-only misconfiguration checks, bounded proof. Use only when scope names these systems or discovery shows their ports."
cwe: [CWE-284, CWE-306, CWE-319, CWE-1392]
---

# Enterprise Applications Methodology — SAP, VoIP/PBX, Mainframe (z/OS, IBM i)

Operator-provisioned tools used here: check `command -v nmap`, `command -v curl`, `command -v tshark`,
`command -v sipvicious_svmap`, `command -v sipvicious_svwar`, `command -v c3270`, `command -v sapcontrol`.
Most are not in the default image. A missing tool is a stop-and-surface (`rules/core.md` §5): hand back the
exact prerequisite (`tool_request` where the role has it), keep the branches that do not need it, and claim no
coverage for the missing one.

**Routing**: this skill owns four platform families of business-critical, stateful, fragile systems. Use it when the
scope names such a system or discovery on another row shows its ports (record the fact, hand back, let a row be
created — a discovered host is not yours, `rules/core.md` §1). Boundaries:

- The web front ends of these platforms (Fiori/ICM, FreePBX admin, z/OSMF) are web applications once you are past
  the platform fingerprint → `skill_load('web-methodology')`; request smuggling against SAP ICM →
  `skill_ref('web-injection-http', 'request-smuggling')`; Java deserialization in SAP Java →
  `skill_ref('web-injection-deserialization', 'java')`.
- The database underneath → `skill_ref('internal-methodology', 'databases-oracle')` (Oracle, Db2),
  `skill_ref('internal-methodology', 'databases-mssql')` (SQL Server); middleware →
  `skill_ref('internal-methodology', 'middleware')`.
- Edge exposure of these systems from the Internet is inventoried first by `skill_load('external-methodology')`.
- ERP, service-desk and SSO web products (Oracle E-Business Suite, ServiceNow, Odoo, CAS, Keycloak) are none of
  these four families → `skill_ref('external-methodology', 'product-front-doors')`.
- Network devices carrying voice VLANs → `skill_load('network-infrastructure-methodology')`.

SAP locks users after failed logons, RACF revokes IDs after a configured
number of bad passwords, IBM i disables profiles after `QMAXSIGN` failures, and PBX fail2ban rules ban the source
address. Every credential-bearing step uses a *provided* test identity;
guess-style enumeration (`cics-user-enum`, `tso-enum`, `svwar`, `svcrack`) is a `noise` item against owned or
test regions only. Production blackouts (month-end close, payroll, batch windows, call-centre hours) go into the
ROE notes before the first packet.

## Platform signatures (discovery)

| Family | Port/endpoint signature | Reference |
|---|---|---|
| SAP NetWeaver | 32NN dispatcher, 33NN gateway (48NN SNC), 36NN message server (39NN internal), 80NN/443NN ICM, 5NN00/5NN01 Java, 5NN13/5NN14 start service, 3299 SAProuter, 1128/1129 Host Agent; `Server: SAP NetWeaver Application Server` | `references/sap-netweaver.md` |
| VoIP / PBX | 5060/5061 SIP (UDP/TCP/TLS), 4569/udp IAX2, 5038 Asterisk AMI, 8021 FreeSWITCH ESL, 8088/8089 Asterisk HTTP/ARI, RTP UDP range, phone provisioning over TFTP/HTTP | `references/voip-sip-pbx.md` |
| z/OS | 23/992 TN3270, 21 FTP (`IBM FTP CS` banner), 22, 446 DRDA (Db2), 1414 MQ, z/OSMF HTTPS | `references/mainframe-zos.md` |
| IBM i | 23/992 TN5250, 449 port mapper, 8470–8476 host servers (+9470–9476 TLS), 446 DDM/DRDA, 2001/2010 IBM Navigator, 445 NetServer | `references/ibm-i.md` |

Installations remap default ports: confirm with `nmap -sV`, never from the number alone.

## Access and prerequisite matrix

| Level | SAP | VoIP/PBX | z/OS | IBM i |
|---|---|---|---|---|
| L0 network only | Port/banner, ICF info pages, start-service version read, gateway/message-server reachability | `OPTIONS` response, banners, provisioning/management port reachability | TN3270 logon screen, FTP banner, TLS state | TN5250 sign-on screen, host-server reachability |
| L1 provided low-privilege identity | Logon, read of own authorisations, `RSUSR003`-class reports if authorised | `REGISTER` of a provided test extension (then unregister) | TSO/ISPF with a test ID; read-only commands | Sign-on, SQL read of system values via IBM i Services |
| L2 provided admin/auditor, read-only | Profile parameters, SM59 destinations, user/role reports | PBX config and CLI listings | `SETROPTS LIST`, `LISTUSER`, `SEARCH`, `RLIST` | `WRKSYSVAL *SEC`, `ANZDFTPWD ACTION(*NONE)`, user and authority reports |
| L2′ operator-run batch | Owner runs reports, sends output | Owner dumps config | Owner runs `IRRDBU00`/`DSMON`, sends files | Owner runs security-audit tooling, sends files |
| L3 change | Writes, RFC calls with side effects, transports | Calls, config changes | Datasets/RACF changes, CICS resource changes | Object/profile changes |

L3 is never read-only: it needs a registered fixture, a `state-change` gate and, on a production system, an ROE line.

## Method

1. **Fragility and windows** — record blackout windows, test client/region/LPAR/tenant availability and the
   owner's emergency contact. Done when each target has an ROE note for blackouts and a named test identity (or
   the explicit statement that none exists and only L0 runs).
2. **Discovery** — signature table above; paced scans (`-T2`, one host at a time). Done when each host has its
   family, version evidence and reachable services recorded (`record_map`).
3. **Pick the reference** for the family and work its read-only checks in the order given.
4. **Bounded proof** — each reference ends with the proof it allows and what is never run; proof is graded per
   `rules/core.md` §7 (`reached`/`accepted`/`effect`) and says only what it shows.
5. **Vendor mapping** — product release → vendor advisory/security note → prerequisite → verdict
   (`skill_ref('external-methodology', 'safe-proof')` vocabulary); the CVE helper vets any public PoC
   (`roles/handler.md` "Helpers").
6. **Cleanup** — registered fixtures removed as registered; any registration, call, session or job closed.

## Gate discipline

| Action | Gate (`rules/core.md` §2) | Why |
|---|---|---|
| Banner/screen reads, `OPTIONS`, unauthenticated info pages, one-request advisory presence checks | none (read-only) | ordinary client traffic |
| Authenticated read-only work with a provided identity | none (provided credential, used as its line says) | |
| Enumerating users/transactions/applications (`svwar`, `cics-enum`, `tso-enum`, `vtam-enum`), default-credential attempts | `noise`; test region/identity only | lockouts, security-violation alerts, bans |
| Using a credential recovered during the engagement | `cred-use` | |
| Offline cracking of captured digests/hashes (SIP digest, RACF DES, SNMP, hashes from tables) | `crack` | operator's decision in every mode, taken in advance for a word list the rules of engagement name |
| Placing a call, registering an extension, writing data, calling write-capable RFC/CICS/OS-command functions | `state-change` on a registered fixture; a call to a number outside the test list is never run | toll fraud, business data, operator-visible effects |
| Gateway/OS-command execution, uploads that create files, exploit code | `state-change`/`destructive` + an ROE line; normally **not run** | remote code execution on a production system of record |

## Using the references

| Area | Reference |
|---|---|
| SAP NetWeaver/ABAP/Java: ports, gateway/message-server/SAProuter ACLs, ICF and start-service exposure, profile parameters, CVE-2025-31324/42999 detection, vendor notes | `references/sap-netweaver.md` |
| SIP/PBX: discovery, registrar/guest/auth checks, management interfaces, provisioning leaks, RTP/SRTP, FreePBX/Asterisk advisories, call-placement limits | `references/voip-sip-pbx.md` |
| z/OS: TN3270 discovery, RACF read-only checks (`SETROPTS LIST`, `IRRDBU00`), CICS transaction security, intrusive NSE scripts and their limits | `references/mainframe-zos.md` |
| IBM i: host servers and exit points, system values, user-profile and authority checks, default passwords | `references/ibm-i.md` |

## Next steps

A shell, credential or data path obtained on the application host → `skill_load('windows-host-methodology')` /
`skill_load('linux-host-methodology')` (OS privesc) and `skill_load('internal-methodology')` (pivoting) with the
`skill_ref('internal-methodology', 'pivot-ligolo-chisel')` reach rules; a SAP or Db2
database credential → `skill_ref('internal-methodology', 'databases-oracle')`. Interactive 3270/5250 screens run through a
screen helper (`rules/core.md` §5b). Credentials and dumps found along the way are evidence files, never notes
(`rules/core.md` §8).
