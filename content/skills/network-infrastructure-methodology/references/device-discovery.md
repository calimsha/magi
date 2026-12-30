# Device Discovery — Identification, Management Ports, Fragile-Device Pacing

Scope/ROE: probe devices one at a time, at a low rate, from the scoped addresses only; control-plane policing and
small CPUs mean an aggressive scan can drop routing adjacencies. If a device stops answering mid-scan, stop that line
of work and say so in the hand-back, as in the OT anomaly rule in
`skill_ref('ot-ics-methodology', 'safety-and-scoping')`; do not retry (`rules/core.md` §1, §9).

## 1. Paced port and service census

```bash
nmap -Pn -sS -T2 --max-rate 20 -p 22,23,80,443,161,830,4786,8443 -oX recon/<dev>-mgmt.xml <ip>
nmap -Pn -sU -T2 --max-rate 10 -p 161,69,500 -oX recon/<dev>-udp.xml <ip>      # UDP is slow; keep the list short
nmap -Pn -sV --version-light -p <open-ports> -oX recon/<dev>-svc.xml <ip>
```

Management and control ports worth recording:

| Port | Service | Meaning |
|---|---|---|
| 22/tcp, 23/tcp | SSH, Telnet | CLI; Telnet is cleartext |
| 80, 443, 8443/tcp | HTTP(S) | IOS XE web UI, ASA ASDM/WebVPN, Junos J-Web, NX-API (`/ins`), RESTCONF (`/restconf/`), vendor GUIs |
| 830/tcp | NETCONF over SSH | Junos/IOS XE/NX-OS programmatic management |
| 161/udp | SNMP | → `references/snmp-assessment.md` |
| 49/tcp | TACACS+ | an AAA server — a high-value neighbour, assess with `references/aaa-management-plane.md` |
| 1812/1813/udp | RADIUS | AAA server |
| 69/udp | TFTP | config/image transfer; reachable TFTP serving configs is a finding |
| 4786/tcp | Cisco Smart Install | see §3 |
| 179/tcp, 646/tcp | BGP, LDP | control plane reachable from untrusted networks is a finding by itself |
| 514/udp, 123/udp | syslog, NTP | log/time sinks; check source filtering |

## 2. Identify platform and version

Order of evidence, strongest first: provided CLI (`show version`) or an offline export; SNMP `sysDescr`
(`snmpget -v2c -c <provided> <ip> 1.3.6.1.2.1.1.1.0`); SSH/Telnet banner; HTTPS default certificate; portal page.

| Tell | Platform |
|---|---|
| `SSH-2.0-Cisco-1.25`, Telnet banner `User Access Verification`, HTTPS certificate `IOS-Self-Signed-Certificate-<digits>` | Cisco IOS / IOS XE |
| `sysDescr` begins `Cisco IOS Software`, `Cisco NX-OS`, `Cisco Adaptive Security Appliance` | by the platform name |
| `sysDescr` contains `Juniper Networks` and `JUNOS`; SSH banner with Junos build; J-Web login at `/` | Juniper Junos |
| Login page titled for the vendor's web UI (`/webui/`, `/admin/`, `+CSCOE+`) | per vendor |

`nmap -sV` and the SNMP engine ID (`nmap -sU -p161 --script snmp-info <ip>`) give vendor and uptime without
credentials. Record `platform`, `version`, `method`, `confidence` as map facts. A version from a banner of a
front-end proxy or a console server is about the proxy.

## 3. Cisco Smart Install (TCP 4786)

Smart Install is a zero-touch Catalyst deployment feature; on 4786 it allows
unauthenticated configuration/image operations (CVE-2018-0171 family). A device with the port open is a finding **without** sending any Smart Install message:

```bash
echo '# anonymous: TCP connect 4786'; nc -zvw3 <ip> 4786
```

Owner-side confirmation from provided access: `show vstack config`, `show tcp brief all | include 4786`;
remediation: `no vstack`. Advisory: cisco-sa-20180409-smi. The
configuration-disclosure and image-replacement abuses are writes/reads on the device: Tier 4 per
`skill_ref('external-methodology', 'safe-proof')`, never run for proof.

## 4. Management exposure verdicts

Per device: which management protocols answer, from which network position (note whether the position is the
user LAN, a server VLAN or the Internet), and whether each is expected. Expected-state rules of thumb: SSH only,
from a management network or jump host; HTTP(S) management off unless used and ACL-restricted; Telnet, TFTP
serving configs, Smart Install, SNMP v1/v2c from user networks → findings.

## 5. IOS XE web UI and similar exposures

On IOS XE, `ip http server`/`ip http secure-server` turn on the web UI that CVE-2023-20198/CVE-2023-20273
abused. From the
network, a reachable web UI login on a router/switch is the exposure; from provided access,
`show running-config | include ip http server|secure|active` shows the state. Implant checks are in
`references/cisco-ios-nxos-asa.md`.

### Policy servers and central managers

**Assumption:** the API of a management appliance needs a login, and the appliance sits behind an ACL.

**Signal:** a management login on 443/8443 reachable from a user or server segment.

**Where:** AAA/NAC servers (Cisco ISE), firewall and fabric managers (FMC, Nexus Dashboard) and SD-WAN
controllers: web applications with root on themselves and authority over every device they manage. In 2026 one
crafted unauthenticated API request to ISE gave root whatever its configuration.

**Test:** product and exact release (UI, about page, `show version`), then the `cve` helper and the vendor's
advisories; with provided access, read the logs for the indicators an advisory names. An exploit request is a
`state-change`/`destructive` gate.

**Proof:** of exposure, reachability from outside the management network and an unfixed release. Reach to report:
the RADIUS/TACACS+ secrets, device credentials and administrator accounts it holds, and every device it pushes
configuration to.

**Not it:** an infrastructure ACL that stops your position (record the control); a vendor-hosted manager
(outside scope).

**Siblings:** the NMS and backup consoles of `skill_ref('internal-methodology', 'infra-high-value')`.

**Completion**: each device row has platform/version/method, the management-service list with position, and
the Smart Install and web-UI verdicts; devices that stopped answering are noted as such.
