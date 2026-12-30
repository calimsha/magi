# Routing and Layer-2 Control-Plane Validation

Scope/ROE: one wrong packet here affects every host on the segment. Order of work: **passive capture →
configuration review → (only with an ROE line, window and owner on call, on an owned segment) gated active
validation.** A config line or `show` output plus, where useful, a passive capture fully evidences a finding; active
exploitation adds risk, not evidence (`rules/core.md` §2).
Switches inside a plant network → `skill_ref('ot-ics-methodology', 'safety-and-scoping')` first.

## 1. Passive classification (a capture position you were given)

The pod needs a legitimate position on the segment (the operator provides a SPAN/mirror port or a host on it).
Capture briefly and read, never replay:

```bash
tcpdump -nn -i <if> -c 300 -w recon/<seg>-ctl.pcap \
  'ip proto 89 or ip proto 88 or ip proto 103 or ip proto 112 or udp port 520 or udp port 1985 or tcp port 179 or tcp port 646 or ether dst 01:80:c2:00:00:00 or ether dst 01:00:0c:cc:cc:cc or ether proto 0x88cc'
tshark -r recon/<seg>-ctl.pcap -Y 'ospf || eigrp || hsrp || vrrp || stp || cdp || lldp || dtp || vtp' -T fields -e frame.number -e _ws.col.Protocol -e _ws.col.Info | head -50
```

(OSPF is IP protocol 89, EIGRP 88, PIM 103, VRRP 112, HSRP UDP 1985, RIP UDP 520, BGP TCP 179, LDP TCP 646;
STP BPDUs go to 01:80:c2:00:00:00, CDP/DTP/VTP to 01:00:0c:cc:cc:cc, LLDP is ethertype 0x88cc.)

What the capture proves:

| Observation | Meaning |
|---|---|
| OSPFv2 header `AuType` 0 (none) or 1 (simple password) | No authentication, or a cleartext key visible in every hello (RFC 2328 appendix D); `AuType` 2 is cryptographic |
| EIGRP/RIP/HSRP hellos without an authentication TLV/field | Unauthenticated adjacency formation |
| BPDUs from an unexpected source/priority | Possible rogue root bridge — an observation to hand to the owner |
| CDP/LLDP/DTP/VTP frames on user-facing ports | Discovery/trunking protocols live where they should be off; DTP frames mean the neighbour is willing to negotiate a trunk |
| DHCP offers from more than one server | Rogue or misconfigured DHCP |

Passive capture is ungated. Captured authentication material (a cleartext OSPF key, a captured MD5 digest) is loot;
offline attack on it is `crack`-gated.

## 2. Configuration review (A2/A3)

**Routing protocols**

| Protocol | Secure state | Red flag |
|---|---|---|
| OSPF | `ip ospf authentication message-digest`/key chain with `cryptographic-algorithm hmac-sha-256` (RFC 5709); OSPFv3 IPsec/auth trailer (RFC 4552, RFC 7166); `passive-interface default` | `authentication null`, simple password, adjacency on user-facing ports |
| EIGRP | named mode `authentication mode hmac-sha-256` | none or MD5 only where SHA-256 is available |
| BGP | per-neighbour auth (TCP-AO, RFC 5925, or MD5 under RFC 2385 where TCP-AO is unavailable); GTSM `ttl-security` (RFC 5082) on eBGP; inbound/outbound prefix-lists or route-maps; `maximum-prefix`; RPKI origin validation (RFC 6811) enabled; communities scrubbed at the edge; operational baseline RFC 7454 (BCP 194) | no auth, accept-all inbound policy, no max-prefix |
| HSRP/VRRP | HSRP MD5/key-chain authentication; note VRRPv3 (RFC 5798) has no authentication field, so protect with segmentation/port controls | unauthenticated first-hop redundancy on user VLANs |
| uRPF / anti-spoof | `ip verify unicast source reachable-via rx` (RFC 3704/BCP 84) on edge interfaces | absent |

Read-only commands: `show ip ospf interface`, `show ip ospf neighbor detail`, `show ip bgp summary`,
`show ip bgp neighbors | include password|TTL|prefix`, `show ip eigrp interfaces detail`, `show standby`,
`show running-config | section router|key chain`; Junos `show configuration protocols | display set`,
`show ospf interface detail`, `show bgp neighbor`.

**Layer 2**

| Control | Check | Red flag |
|---|---|---|
| DTP / trunks | `show interfaces trunk`, `show interfaces <if> switchport` | Administrative Mode `dynamic auto/desirable` on access ports; no `switchport nonegotiate` on trunks |
| Native VLAN | `show interfaces trunk` | native VLAN 1 or a user VLAN carried untagged |
| Unused ports | `show interfaces status` | up/enabled in default VLAN 1 |
| VTP | `show vtp status` | server mode with default/no password on a flat domain; transparent/off or VTPv3 with a password is the expected state |
| STP | `show spanning-tree summary`, BPDU guard/root guard presence | PortFast on trunks without BPDU guard; root bridge not deterministic |
| DHCP snooping, DAI, IP Source Guard | `show ip dhcp snooping`, `show ip arp inspection`, `show ip verify source` | not enabled on user VLANs |
| Port security / 802.1X | `show port-security`, `show dot1x all` | none on user-facing ports; bypassable forms: `references/nac-bypass.md` |
| Storm control | `show storm-control` | absent |

A "dynamic auto" access port, with the `show interfaces <if> switchport` output, **is** the VLAN-hopping finding.
Quote the output; do not negotiate a trunk to prove it.

## 3. Gated active validation (owned segment only)

Only with an ROE line naming the technique and segment, a change window, a rollback and the owner watching.
Production default: do not run.

| Technique | Why it cannot be bounded on production | Gate |
|---|---|---|
| Forming an OSPF/EIGRP/BGP adjacency or injecting a route | A bad route black-holes or loops real traffic for every host | `destructive`; owned lab segment |
| STP root claim, BPDU injection | Re-converges the whole L2 domain | `destructive`; lab |
| DTP trunk negotiation / VLAN hop | Moves your port into trunk state on a live switch | `state-change`; lab |
| DHCP starvation/rogue DHCP, ARP spoofing | Degrades connectivity for the segment (`skill_load('internal-methodology')` flags this class) | `state-change`/`destructive`; lab |

Tools for a lab (`yersinia`, `scapy`, a routing daemon such as FRR) are operator-provisioned; ask through
`tool_request`. Register anything you create (a neighbour, a rogue DHCP scope) as a fixture before creating it and
tear it down as registered.

## 4. Findings and completion

Finding statement = control, where, evidence (config line, `show` output or capture frame), effect-if-exploited
described, not demonstrated. **Completion**: every protocol seen in the capture or configured on the device has an
authentication/filtering verdict, every L2 control in §2 has a verdict per access-layer switch sampled, and the
list of active techniques *not* run (with the reason) is stated in the hand-back.
