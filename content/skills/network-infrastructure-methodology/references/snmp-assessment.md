# SNMP Assessment — v1/v2c/v3, Views, Write Access, Config-Copy MIB

Scope/ROE: device view of SNMP (inventory, topology, routing, and with write access configuration); host SNMP is in
`skill_ref('internal-methodology', 'misc-services')`. Walks run one device at a
time at a low rate; a full-MIB walk of a large routing table can stress a small control plane (`rules/core.md` §1, §4).

## 1. Detect version and state (no guessing yet)

```bash
nmap -Pn -sU -p161 --script snmp-info <ip>          # engine ID, vendor, uptime; works for v3 without credentials
```

Use a provided community/user first. With none, probe a **short** default list (`public`, `private`, `community`,
plus names the client's naming convention suggests; at most about five strings per device):

```bash
printf 'public\nprivate\ncommunity\n' > tmp/snmp-short.txt
onesixtyone -c tmp/snmp-short.txt <ip>
```

A larger wordlist (the SecLists SNMP lists) is a `noise` gate. A string accepted this way is a *recovered*
credential: record it in an evidence file (`record_cred` with the reference), and its later use is `cred-use`
(`rules/core.md` §2, §8). Never `-c` through a list of hundreds of strings at a production device.

## 2. Read-only enumeration (A1)

Numeric OIDs avoid MIB-loading problems (`-On`); `-t 5 -r 1` bounds waits; one walk at a time:

```bash
C=<provided-community>
snmpget  -v2c -c $C -On <ip> 1.3.6.1.2.1.1.1.0 1.3.6.1.2.1.1.5.0 1.3.6.1.2.1.1.3.0   # sysDescr, sysName, sysUpTime
snmpwalk -v2c -c $C -On -t 5 -r 1 <ip> 1.3.6.1.2.1.2.2        | tee evidence/<dev>-snmp-iftable.txt
snmpwalk -v2c -c $C -On -t 5 -r 1 <ip> 1.3.6.1.2.1.4.22       | tee evidence/<dev>-snmp-arp.txt   # ARP: live neighbours
snmpwalk -v2c -c $C -On -t 5 -r 1 <ip> 1.3.6.1.2.1.4.24       | tee evidence/<dev>-snmp-routes.txt # ipCidrRouteTable
snmpwalk -v2c -c $C -On -t 5 -r 1 <ip> 1.3.6.1.2.1.47.1.1.1.1 | tee evidence/<dev>-snmp-entity.txt # model/serial/firmware
snmpwalk -v2c -c $C -On -t 5 -r 1 <ip> 1.3.6.1.4.1.9.9.23.1.2.1.1   # Cisco CDP neighbours (cdpCacheTable)
snmpwalk -v2c -c $C -On -t 5 -r 1 <ip> 1.0.8802.1.1.2.1.4           # LLDP remote systems
```

Yields: `sysDescr` → platform/release for advisory mapping; interface and ARP tables → segment and
neighbour map (`record_map`, pivot picture); routes → networks beyond the device; entity MIB →
model/serial (end-of-life check); CDP/LLDP → adjacent devices, each a `new-host` question if not in scope.

Check **view scope**: does the community return `snmpCommunityMIB` (`1.3.6.1.6.3.18`), `snmpUsmMIB`
(`1.3.6.1.6.3.15`) or `snmpVacmMIB` (`1.3.6.1.6.3.16`) content? Cisco's mitigation for CVE-2025-20352 excludes
exactly those from the view (below); a community with an unrestricted `iso` view is a finding.

## 3. Write access (state-change, owned object only)

A default/guessable read-only community is a finding on its own. A **read-write** community is critical on
network gear (config exposure/replacement paths below). To prove write without changing behaviour, set a
MIB-II object that the standard defines as read-write (`sysContact`, `sysLocation`; RFC 3418) on a registered
fixture, then restore it. It needs a `state-change` gate naming the device and OID:

```bash
snmpget -v2c -c $RW -On <ip> 1.3.6.1.2.1.1.6.0                      # sysLocation: original value, saved to evidence
snmpset -v2c -c $RW <ip> 1.3.6.1.2.1.1.6.0 s "<proof_marker>"       # marker from proof_marker, not invented
snmpget -v2c -c $RW -On <ip> 1.3.6.1.2.1.1.6.0                      # read-back = effect proof
snmpset -v2c -c $RW <ip> 1.3.6.1.2.1.1.6.0 s "<original value>"     # restore; verify with a final snmpget
```

The proof is the read-back of your marker. The restore is the removal exactly as registered
(`rules/core.md` §2, Fixtures and clean-up).

**Config-copy and execute MIBs are not proofs.** `CISCO-CONFIG-COPY-MIB` (`ccCopyTable`,
`1.3.6.1.4.1.9.9.96`) lets a writer make the device push its configuration to a TFTP/FTP/SCP target or load one;
`NET-SNMP-EXTEND-MIB` runs commands on net-snmp-based systems. Both turn a write community into configuration
disclosure or takeover. Report them as the *capability* the write access gives (evidence: the MIB subtree answers
to the write community via `snmpwalk`), and run them only on an owned lab device or under an ROE line that names
them.

## 4. SNMPv3

```bash
snmpwalk -v3 -l authPriv -u <user> -a SHA -A "<authpass>" -x AES -X "<privpass>" -On <ip> 1.3.6.1.2.1.1
```

Provided v3 users only. Findings: `noAuthNoPriv` or `authNoPriv` users where `authPriv` is expected; MD5/DES
algorithms; users with write views. Username enumeration through response differences exists but is a guess
loop (`noise`). Captured v3 authentication exchanges can be attacked offline: hashcat carries SNMPv3 modes
(`hashcat --help | grep -i snmp`) behind the `crack` gate and an ROE line.

## 5. Advisory relevance: CVE-2025-20352

Cisco IOS/IOS XE SNMP stack overflow (`cisco-sa-snmp-x4LPhte`): DoS needs an
SNMPv1/v2c read community or valid v3 credentials; code execution as root on IOS XE additionally needs
administrative (priv-15) credentials. Affected devices have SNMP enabled and the affected OID not
excluded; IOS XR and NX-OS are not affected. Report a reachable, guessable community on an unpatched
IOS/IOS XE device. Mitigation: restrict SNMP to trusted users and exclude the OID with a view
(`snmp-server view NO_BAD_SNMP … excluded`, then `snmp-server community <name> view NO_BAD_SNMP RO`; for v3 the
group `read`/`write` view). Do not
send crafted SNMP packets to prove it: the failure mode is a device reload.

Owner-side checks from provided CLI: `show running-config | include snmp-server community`,
`show running-config | include snmp-server group`, `show snmp user`, `show snmp host`.

## 6. Findings table

| Observation | Severity guide | Evidence |
|---|---|---|
| Default/guessable v1/v2c community, read-only | High on network gear | `snmpget` sysDescr output with the string |
| Read-write community | Critical | write/restore read-back (gated) or owner config line `snmp-server community X RW` |
| Community without ACL/source restriction, reachable from user or Internet networks | Medium–High | config line / reachability |
| v1/v2c where v3 authPriv is feasible | Low–Medium | config |
| Unrestricted view exposing USM/community MIBs | Medium | walk output |
| SNMP on an unpatched release with CVE-2025-20352 prerequisites | per advisory CVSS; state prerequisites | version + community evidence |

**Completion**: each device has an SNMP verdict (versions enabled, strength/ACL, view scope, write status
`tested|capability-only|not-tested`), the enumeration files are under `evidence/`, any found community is recorded
as a credential reference, and any write test is restored and recorded resolved.
