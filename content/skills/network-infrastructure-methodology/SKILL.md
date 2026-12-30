---
name: network-infrastructure-methodology
description: "Routers, switches and firewalls (IOS, NX-OS, ASA, Junos): config review, SNMP, RADIUS and TACACS+, 802.1X and MAB ports, Cisco ISE, routing and layer 2. Read-only by default, active validation gated."
cwe: [CWE-261, CWE-306, CWE-319, CWE-327, CWE-521, CWE-1392]
---

# Network Infrastructure Methodology — Routers, Switches, Firewalls as the Target

Operator-provisioned tools used here: check `command -v nmap`, `command -v snmpwalk`, `command -v snmpget`,
`command -v onesixtyone`, `command -v ssh-audit`, `command -v tcpdump`, `command -v tshark`.
Missing tool → stop-and-surface (`rules/core.md` §5): hand back the exact prerequisite, keep the branches that do
not need it.

**Routing**: this skill owns the *management and control plane of network devices*: administration
(SSH/Telnet/web/SNMP/NETCONF), login (local accounts, AAA), configuration, vendor advisories, and whether routing and
layer-2 protocols are authenticated and filtered. Boundaries:

- An Internet-facing VPN gateway or firewall assessed from outside → `skill_load('external-methodology')`
  (`skill_ref('external-methodology', 'edge-appliance-assessment')`).
- Hosts and services on the network (SMB, databases, SNMP on a *host*) → `skill_load('internal-methodology')`;
  its `skill_ref('internal-methodology', 'misc-services')` covers generic SNMP/DNS/SMTP and
  `skill_ref('internal-methodology', 'infra-high-value')` the NMS/backup consoles that manage devices, and
  `skill_ref('internal-methodology', 'hypervisors')` the hypervisor consoles.
- A printer or multifunction device (9100/515/631, scan-to-folder, an address book) →
  `skill_ref('internal-methodology', 'printers')`.
- A PBX or IP phones on a voice VLAN (SIP on 5060, phone provisioning over TFTP) →
  `skill_ref('enterprise-applications-methodology', 'voip-sip-pbx')`; 3299 (SAProuter) → its `'sap-netweaver'`.
- A device in hand, opened: a serial or JTAG header → `skill_ref('hardware-methodology', 'debug-interfaces')`; a flash
  chip to read → its `'flash-storage'`.
- Switches or routers inside a plant/process network → `skill_ref('ot-ics-methodology', 'safety-and-scoping')`
  first; that skill's process-safety rules override anything here.
- Wireless LAN controllers and the radio layer → `skill_load('wireless-methodology')`.

**Network devices are shared infrastructure**: a crashed router or wrong configuration line cuts every user
downstream. Read-only is the default; configuration changes, routing/L2 injection and exploit packets are gated,
window-bound and, when they cannot be bounded, run on an owned lab device or by the operator.

## Access matrix (what each level lets you do)

| Level | How you hold it | Read-only techniques | Notes / gate |
|---|---|---|---|
| A0 Network position only | Reachability, a capture position | Banners, port census, passive CDP/LLDP/STP/routing-hello capture, SNMP probing with provided strings | No gate for passive capture; `noise` for community wordlists |
| A1 SNMP read | Provided or found community / v3 user | MIB walks (system, interfaces, ARP/routes, entity, CDP/LLDP) | A *found* string is a recovered credential: use is `cred-use` |
| A2 CLI read | Provided read-only or privileged account | `show` commands, config review, version for advisories | Provided accounts need no gate; do not enter configuration mode |
| A3 Offline config | Operator-supplied export, backup, support bundle | Everything in the vendor references, offline | Preferred path; secrets in it are loot (`rules/core.md` §8) |
| A4 Write | Config mode, `snmpset`, packet injection | Not read-only | `state-change`/`destructive`; owned lab or operator-run; fixture and rollback first |

## Method

1. **Discover and identify** (`references/device-discovery.md`): management ports, banners, platform and
   version, management exposure. Done when each device row has vendor, platform, version (with method) and the
   list of reachable management services.
2. **SNMP** (`references/snmp-assessment.md`): version, community/user strength and ACLs, view scope, write
   access, config-extraction MIB exposure. Done when each device has an SNMP verdict row.
3. **Credentials and AAA** (`references/aaa-management-plane.md`): authentication path, local fallback,
   authorization/accounting, SSH hygiene, management ACLs, default-credential checks within the lockout rules.
4. **Config review** by vendor: Cisco `references/cisco-ios-nxos-asa.md`; Juniper `references/junos.md`. Done when every
   check in the vendor table has a verdict from evidence (config line or command output), not from memory.
5. **Advisories**: exact release → vendor advisory/Software Checker → feature/auth prerequisites → verdict, with
   the same verdict vocabulary as `skill_ref('external-methodology', 'safe-proof')`. Exploit packets against a
   router/switch are Tier 4 and need a gate, an ROE line and the owner on call.
6. **Routing and L2 controls** (`references/routing-l2-controls.md`): passive capture to classify protocols and
   authentication on the segment, config review of authentication/filters, gated active validation only on an
   owned segment. Done when each control has evidence: config line, `show` output or capture.
7. **Evidence and hand-off** — device outputs go to `evidence/` through the command that produced them
   (`| tee`); configs and recovered secrets are loot; findings name the config line or output that proves them.

## Using the references

| Area | Reference |
|---|---|
| Finding and identifying devices; management ports; Smart Install; policy servers and central managers; fragile-device pacing | `references/device-discovery.md` |
| Wired 802.1X and MAC authentication bypass: open when a port demands 802.1X, admits by MAC, or a config shows MAB or multi-host | `references/nac-bypass.md` |
| UDP 161 answers, or a community or v3 user in hand: walks, views, write test, config-copy MIB, CVE-2025-20352 | `references/snmp-assessment.md` |
| Cisco IOS/IOS XE, NX-OS, ASA/FTD: read commands, config checks, password types, advisories | `references/cisco-ios-nxos-asa.md` |
| Juniper Junos: read commands, config checks, `$9$`, RE-protection filter, J-Web, advisories | `references/junos.md` |
| TACACS+/RADIUS/local AAA, RADIUS on UDP 1812/1813 across a shared segment (VPN and device logins), SSH, management ACLs, default credentials, role limits | `references/aaa-management-plane.md` |
| OSPF, EIGRP, HSRP, STP, DTP, VTP or CDP frames in a capture, or their config: authentication, filtering, DHCP snooping/DAI, gated active validation | `references/routing-l2-controls.md` |

## Gate discipline

| Action | Gate (`rules/core.md` §2) | Why |
|---|---|---|
| Passive capture on a position you hold; port/banner reads; `show` commands with provided access | none | read-only |
| SNMP guessing with a short default list (≤ ~5 strings, one device at a time) | none; larger lists `noise` | lockout-free but loud |
| Using a community/credential *found* during the engagement | `cred-use` | authentication with recovered material |
| Login attempts with default credentials | `noise` (and lockout policy first) | AAA lockout locks real admins out |
| Entering configuration mode, `snmpset`, TFTP/`copy`, creating accounts | `state-change` on a registered fixture | modifies the device |
| Route/neighbour injection, STP root claim, DHCP/ARP manipulation, DTP trunking | `state-change`, and `destructive` when it can black-hole or loop traffic; never on production without an ROE line and window | affects every host on the segment |
| Exploit packet against device software | `state-change`/`destructive` + ROE line | crashes or reloads the device |
| Offline cracking of hashes/captured keys | `crack` | operator's decision in every mode, taken in advance for a word list the rules of engagement name |

## Tools

`nmap` (`-sV`, `--script snmp-info`; `-sU -p161`), `snmpget`/`snmpwalk`/`snmpbulkwalk` (net-snmp),
`onesixtyone` (community probe), `ssh-audit`, `tcpdump`/`tshark` for passive protocol classification, `hashcat` for
the gated cracking of recovered hashes (mode lookup: `hashcat --help | grep -i cisco`; hash identification per
`skill_ref('web-crypto', 'primitives')`). Offline config review uses `grep`/`awk` over the exported file; config
parsers or Batfish are operator-provided (`tool_request`). Active L2 tools (`yersinia`, `scapy`, a routing daemon)
are lab-only and operator-provisioned.

## Next steps

Recovered device credentials or community strings: handle as loot, then check reuse only within ROE
(`skill_ref('internal-methodology', 'default-creds')`). A device that gives a view of other segments: record the
reach, `skill_ref('internal-methodology', 'pivot-ligolo-chisel')` for pivoting, and re-confirm scope on landing in a
new segment. Management consoles (NMS, SDN controllers, firewalls' central managers) found while reviewing:
`skill_ref('internal-methodology', 'infra-high-value')`.
