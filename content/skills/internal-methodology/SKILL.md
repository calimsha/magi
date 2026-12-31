---
name: internal-methodology
description: "Internal network services, not AD: databases, Java app servers, printers, hypervisors (vCenter, Proxmox), backup and monitoring consoles, shells, pivoting. Host post-exploitation routes to windows-host-methodology / linux-host-methodology, AD to ad-methodology; keeps blast-radius awareness, flagging gates, harvested-credential handling and severity framing."
cwe: [CWE-22, CWE-269, CWE-306, CWE-502, CWE-521, CWE-1392]
---

# Internal Methodology — Routing Spine & Engagement Guidance

Entry point for the non-AD internal network corpus; per-surface references load only when committed to. Any foothold on a host routes to `skill_load('windows-host-methodology')` / `skill_load('linux-host-methodology')`.

## The funnel (large ranges)

Pipelines, not sweep commands: the harness runs those the seed's steps name, a scout starts them on a row with no such step (`pipeline_start`, `job_wait`).
Order: discovery `int-sweep` on a range, `ext-resolve` by the pod's own resolver on listed names, census `int-ports`, `int-ssh`, under `roe.depth: testing` alone `int-smb` and
`int-ldap` (a domain name marks a directory controller: AD work goes to `ad-methodology`), `ext-web`, `ext-tls`, detection `int-detect` (tcp services), `ext-detect`
(web), no template of which sends a login. Rates and tags come from `roe.scan` and the type, never the scout. The
harness ranks hosts and groups clusters; scouts do not rank; the planner promotes the top clusters within the target
budget. Cluster rows: `references/recon.md`.

- OT role stops the funnel (`ot-ics-methodology`); an AD domain is one target (`ad-methodology`).
- Default credentials only via the gated `int-default-login` (non-web; `ext-default-login` for web), which the harness runs on the operator's approval.

## Using the references

| Reference | Surface |
|---|---|
| `references/recon.md` | Host/service discovery — **always first** |
| `references/audit-findings.md` | The target's source was audited: reproducing the accepted findings live (the step `audit-findings`) |
| `references/edge-appliances.md` | A foothold on a VPN gateway or firewall, DC logons coming from its address, TeamViewer/AnyDesk/ScreenConnect on a host: CVE chains, harvest, pivot to AD |
| `references/hypervisors.md` | vCenter, ESXi, Proxmox, Hyper-V: open when a hypervisor or its console/directory ports are on the map, or you hold rights on one guest only |
| `references/infra-high-value.md` | A backup server (Veeam, Commvault; domain-joined ones), monitoring (Zabbix, PRTG, Prometheus, Grafana) or an RMM console's login page: estate-wide harvest, job-manipulation exec |
| `references/printers.md` | Printers/MFPs: open when 9100/515/631 or a device web UI answers, one of its pages takes a file name, or scan-to-folder or LDAP lookup is set up |
| `references/default-creds.md` | Default/well-known creds — cheapest first move, before any brute force |
| `references/databases-mysql-postgres.md` | MySQL (3306), PostgreSQL (5432) |
| `references/databases-mssql.md` | MSSQL: command execution, impersonation, stored credentials, linked servers (one whose host has no DNS record) |
| `references/databases-redis-mongo-elastic.md` | Redis (6379), MongoDB (27017), Elasticsearch and OpenSearch (9200); a login that sees only some documents of an index |
| `references/databases-oracle.md` | Oracle TNS (1521) |
| `references/middleware.md` | Tomcat, JBoss, WebLogic, WebSphere, RMI/JMX, JDWP, serialized Java or .NET objects |
| `references/remote-access.md` | SSH, Telnet, RDP, WinRM (5985/5986), VNC, Citrix ICA |
| `references/file-services.md` | SMB, FTP, NFS, rsync |
| `references/misc-services.md` | SMTP, SNMP, DNS, IPMI/BMC (623) |
| `references/c2-shells.md` | Code execution and no shell yet, or a shell without a TTY: listeners, one-liners, msfvenom, file transfer |
| `references/pivot-ligolo-chisel.md` · `references/pivot-ssh-builtin.md` | A host that reaches a segment you do not: Ligolo-ng first, Chisel fallback · SSH-SOCKS, or netsh portproxy/Plink/socat when no tool can be dropped |
| `references/pivot-capture-transfer.md` | A callback, a second hop or a file must cross a pivot |
| `references/credential-reuse.md` | A password, key or NT hash from one host, to try on its siblings |
| `references/data-impact.md` | Bounded business-impact proof — invoke with `skill_ref('internal-methodology', 'data-impact')` |
| `references/exec-safe-tools.md` | An alias-named tool is `command not found`: real invocations, `/opt/resources` staging paths |

**Family boundary**: `internal-*` covers generic, non-AD internal networks. On a domain-joined network, `ad-methodology` takes over anything AD-specific; both families are used together on a mixed network. **Entry from web/application work**: a result that executes code in a host's context (command injection, webshell, upload that runs, deserialization RCE) enters at step 3 below, then hands the foothold to `skill_load('windows-host-methodology')` / `skill_load('linux-host-methodology')`; a Java app server reached as a network service is `references/middleware.md`.

## High-Value / Blast-Radius Asset Awareness

**Technique detail lives in `references/hypervisors.md`, `references/infra-high-value.md` and `references/edge-appliances.md`.** On sight, treat as tier-0-equivalent: **hypervisor management planes** (every VM's disk, live console, snapshot/clone exfil), **backup infrastructure** (credentials or direct access to every backed-up host; disruption removes the recovery path), **network/monitoring management** (NMS, syslog/SIEM, SNMP-managed devices — segment-wide visibility/control), **jump/bastion hosts** (ready-made pivots), **credential vaults / secret stores**. Identify them during `references/recon.md` and confirm scope explicitly before acting — the same threshold `ad-methodology` applies to tier-0/tier-1 AD assets.

## Actions Worth Flagging Before Running

Each reference flags its own inline; flag these before running:

- **Unauthenticated RCE exploits** (EternalBlue, SMBGhost, BlueKeep) — crash-prone; confirm patch level, get an explicit go-ahead.
- **Kernel privesc exploits** (Dirty Pipe/COW, PwnKit, DirtyCred…) — same crash risk; correlate patch level first (`windows-privesc` / `linux-privesc` → Kernel Exploits).
- **Brute forcing anything** — lockout risk on SMB/SSH/FTP/RDP/Telnet/DBs; check the lockout policy first; default credentials only via the gated pipeline, any other attempt is a flagged, throttled, targeted list.
- **ARP/DHCP poisoning and active MITM positioning** — degrades the whole segment; flag explicitly.
- **NFS `no_root_squash` writes** — can affect every client mounting the share.
- **Reaching a new segment via a pivot** — expands tested scope; re-confirm scope at the checkpoint.
- **Log, history and timestamp tampering** — destroys client evidence, never part of cleanup; only with RoE authorization and an approved `destructive` gate (`windows-cleanup` / `linux-cleanup`).

Privesc recovers credential material (hive dumps, SSH keys, config/history plaintext, browser-saved creds). Handle it to the `skill_ref('ad-methodology', 'credential-access')` standard: store with evidence, reuse only to show impact, account for it at close-out.

## Internal-Network Severity Framing

The shared tier definitions, floor and marginal-capability caps are `skill_ref('web-methodology', 'severity')`; this
paragraph is the internal-network delta on top of them.

Severity tracks **how many hosts a given piece of access or credential material actually reaches, and what those hosts are**:

- Local privesc on one host with no demonstrated reach beyond it is a contained finding — score what that one host's compromise means on its own, not "the whole network."
- Credential reuse or a pivot chain reaching a tier-0/tier-1 asset (above) is Critical regardless of hop count (same as `skill_ref('adcs-methodology', 'adcs-templates')` ESC1).
- Spray/key reuse across a large fraction of the fleet (`references/credential-reuse.md`) is Critical even without a named high-value asset.
- Where a reach chain can't be safely completed within RoE, say so and rate on demonstrated reach plus a documented, credible unblocked-path argument — don't silently cap severity.

## Suggested Testing Order

Start with `references/recon.md` regardless of starting position:

1. **`references/recon.md`** — always first: read what the first look recorded of the host (your row's map; `ports.tsv`, `artifact_query`) and scan what it left: a port whose product it did not name, and, only where the task or a step of the row names them, UDP and the TCP ports past the 1,000 most common. A range with no first look is swept first, then scanned one host at a time. Check whether the network is domain-joined (if so, `ad-methodology` takes anything AD-specific while this family continues for non-AD services).
2. **Open service found** → the matching service reference above (MSSQL and SMB are usually the highest-value starts on a mixed network). The step `service-access` reads what the scan recorded of a port (service, product, banner, script output) for what it gives to nobody, and sends the port nothing: asking the service is the task of the lead it records. **Before brute-forcing, read the lockout policy and take `references/default-creds.md`** (the gated pipeline, never ad hoc).
3. **Code execution on a host** → **`references/c2-shells.md`**: catch the callback on your booked port (`listener.alloc` / `listener_request(purpose)`, never a tool default) inside a `session_open` session; plain reverse shell first; never start the teamserver or generate implants. Pivot to other ranges with **Ligolo-ng** (`references/pivot-ligolo-chisel.md`; chisel + `proxychains4` for HTTP-only egress).
4. **Any foothold on a host** → **`skill_load('windows-host-methodology')`** / **`skill_load('linux-host-methodology')`**.
5. **Business-impact proof needed** → **`skill_ref('internal-methodology', 'data-impact')`**: metadata first, stop at the approved redacted sample.
6. **Credentials in hand** → **`references/credential-reuse.md`**, then `references/pivot-*.md`: siblings first, then unroutable segments.
7. **Landed in a new segment** → loop to step 1 on that segment after re-confirming scope.

Technologies step 2 meets that no reference above holds:

| What is seen | The lead's question | Skill to open |
|---|---|---|
| A port that speaks an industrial protocol, or a segment of process-control devices (PLCs, HMIs, Modbus/S7/CIP/DNP3/BACnet/OPC UA) | which device, at which level; nothing is sent unless the engagement's checklists name `ot-ics-methodology` | `skill_ref('ot-ics-methodology', 'safety-and-scoping')`, whose passive-first, no-writes discipline **supersedes** this family's scanning and default-credential workflows |
| SAP ports (32NN, 33NN, 3299), SIP on 5060, a TN3270 or TN5250 screen | what does it give with no session, read-only and paced as its reference says | `skill_ref('enterprise-applications-methodology', 'sap-netweaver')` / `'voip-sip-pbx'` / `'mainframe-zos'` / `'ibm-i'` |
| A router, a switch or a firewall by its ports and banner | which management services are cleartext; a community is a guessed credential, its gate | `skill_ref('network-infrastructure-methodology', 'device-discovery')`, `skill_ref('network-infrastructure-methodology', 'snmp-assessment')` |
| An anonymous Docker API or a registry in the scan | what does it run, and as whom on the host | `skill_ref('containers-methodology', 'docker-sockets-registry')` |

## Version-specific vulnerabilities

The CVE rows in these references are anchors, not a current list. When a CVE table or version-gated note might cover what you fingerprinted (exact product/version from a banner or package list, Windows build + KBs from `systeminfo`, kernel from `uname -a`, `sudo -V`), the handler spawns a `cve` helper (`spawn_helper(role="cve", skill="cve-research", …)`) with that exact version and evidence. A returned PoC stays quarantined: a `generator` builds it, the handler runs it behind its gate. A hand-back with no applicable CVE closes that branch only. On a row held to the checklists this is the `cve-research/advisory-lookup` step: the coordinator books one helper for each product the map holds at an exact version, once in the run, the operating-system build among them (a Windows one again once it carries its update revision), and each CVE it records with exploit code is a facet of the row.

## Neighbouring families

A wired port that asks for 802.1X or admits by MAC is `skill_ref('network-infrastructure-methodology', 'nac-bypass')`. A segment reached *over radio* (Wi-Fi, BLE) is `skill_load('wireless-methodology')` — its radio-layer gates precede this family's service testing.

- The sign-in page of Oracle EBS (`/OA_HTML/`), ServiceNow, Odoo (8069), CAS, Keycloak (`/realms/`), a file-transfer or remote-support server or a mail gateway → `skill_ref('external-methodology', 'product-front-doors')`.
- A shell on a Mac (`sw_vers` answers) → `skill_ref('macos-methodology', 'host-baseline')`.
