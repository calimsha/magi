# Further OT Protocols — Passive Census First

Scope: protocols beyond the six of `references/protocols.md`: utility telecontrol and substation (IEC 60870-5-104,
IEC 61850), Ethernet fieldbus (PROFINET, EtherCAT), vendor controller protocols (Omron FINS, Mitsubishi MELSEC MC,
GE SRTP, CODESYS), legacy OPC DA, HART-IP, and IIoT messaging (MQTT/Sparkplug, LoRaWAN, Zigbee). The spine's rules
hold: capture first, one device at a time when active work is in the ROE, and every write-class operation is a
`destructive` gate (`rules/core.md` §2) that this reference *names by class and never spells as a sequence*.

Confirm a dissector exists on the installed build before planning around it: `tshark -G protocols | grep -i <name>`.
Stock Wireshark has no dissector for GE SRTP, CODESYS or Mitsubishi MC; CISA's ICSNPP Zeek parsers cover GE-SRTP,
Omron FINS, HART-IP, EtherCAT, PROFINET IO CM and others (https://github.com/cisagov/icsnpp), where the operator
provisions Zeek. A protocol without a parser is censused by flows (ports, peers, packet sizes) and nothing more.

## IEC 60870-5-104 (TCP 2404)

Telecontrol between a control centre and RTUs and substations; the base standard has no authentication or
encryption (IEC 62351-3 adds TLS, -5 adds application authentication).

- **Passive census**: `tshark -Y "iec60870_104"`; per flow the controlling station, controlled station, common
  address of the ASDU and information-object addresses seen. Command traffic is a type ID 45–69 in the control
  direction with cause of transmission 6 (activation):
  `tshark -r <pcap> -Y "iec60870_asdu.typeid >= 45 && iec60870_asdu.causetx == 6"`. Type 100 (general
  interrogation) and 101 (counter interrogation) read state; 103 (clock synchronisation) and 105 (reset process)
  change the device. A controlling station that is not the documented master is a finding lead.
- **Findings**: plaintext 2404 across a boundary, no IEC 62351 use, a second controlling station, redundant
  connection groups that accept any peer address.
- **Write class (documented only)**: single, double and regulating-step commands, set-point commands, bit-string
  commands, clock sync, reset process.

## IEC 61850 (MMS TCP 102, GOOSE and Sampled Values at layer 2)

- **Passive census**: `mms` for client/server sessions, `goose` and `sv` for layer-2 multicast (EtherType 0x88B8
  and 0x88BA). Capture from a mirror inside the substation LAN only; GOOSE is time-critical and a loop or a
  duplicate source is an incident.
- **Findings**: GOOSE and SV frames visible on a segment that also carries station-level clients; MMS clients on
  the station bus that are not the documented SCADA gateway; IED configuration files (SCD/ICD) on file shares
  that give the whole data model.
- **Write class (documented only)**: MMS control services, GOOSE publication (any injected frame can trip
  protection), and setting-group changes.

## PROFINET and EtherCAT (layer 2)

- **PROFINET**: real-time and discovery frames use EtherType 0x8892; the identity of every device (name of
  station, vendor and device ID, IP) travels in DCP and LLDP frames. Passive: `tshark -Y "pn_dcp || pn_rt || lldp"`
  and `pn_io` for the acyclic channel. A DCP *Identify* multicast is an active frame to every device on the
  segment: ROE-first and one per engagement. DCP *Set* renames a device or changes its IP: write class.
- **EtherCAT**: EtherType 0x88A4; `tshark -Y "ecat"` lists the master and the slave chain order. A capture needs a
  tap in the ring or at the master port; a node that is added to an EtherCAT segment can disturb its cycle, so no
  active work.
- **Findings**: DCP Set accepted from any host (the device has no write protection), device names that reveal
  function, layer-2 reachability from an IT segment (a segmentation finding), vendor engineering ports open.

## Omron FINS, Mitsubishi MELSEC MC, GE SRTP, CODESYS

| Protocol | Where it lives | Passive census | Read-class identification | Write/control class |
|---|---|---|---|---|
| Omron FINS | UDP and TCP 9600 | `omron` dissector, ICSNPP Omron FINS | controller-data read (model, version) | memory-area write, run/stop, program area access |
| Mitsubishi MELSEC MC (SLMP) | a TCP/UDP port chosen in the PLC's configuration, so identify by traffic | flow census (no stock dissector) | batch read of device memory | batch write, remote run/stop/reset, password unlock |
| GE SRTP | TCP 18245 | ICSNPP GE-SRTP, flow census | CPU and rack identification reads | memory writes, stop |
| CODESYS runtime | gateway and runtime ports vary by version (V2 and V3 differ); take them from the capture | flow census | runtime identification | online change, download, login with a runtime password, start/stop |

Common findings across the four: no authentication on the vendor protocol (the protocol is the access control),
authentication present but with a default or empty password, and engineering software reaching controllers from
an IT subnet. The finding is the *path and the auth mode*; demonstrating a write is a ROE and `destructive`
decision, with a pre-recorded revert (`record_cleanup`).

## OPC DA (classic, DCOM)

Legacy OPC servers sit on Windows hosts and use DCOM (TCP 135 plus dynamic high ports). Assess the host
(`skill_ref('internal-methodology', 'recon')`, DCOM hardening), the OPC server's access settings, and passively
which clients read and write which tags. OPC DA tag writes have the same process effect as any write; the
migration path is OPC UA (`references/protocols.md`).

## HART-IP (TCP and UDP 5094)

`tshark -Y "hart_ip"` (the dissector is `hart_ip`). Identification and device-variable reads are the read class;
writing device configuration, loop calibration or trim commands is write class and can change a transmitter's
output. Passive census names the HART-IP gateways and the field devices behind them.

## MQTT and Sparkplug B

- **Passive census**: `tshark -Y "mqtt"` shows brokers, client IDs and topics. Sparkplug B topics follow
  `spBv1.0/<group_id>/<message_type>/<edge_node_id>[/<device_id>]`; message types NBIRTH, NDEATH, NDATA, NCMD,
  DBIRTH, DDATA, DCMD and STATE (Sparkplug specification 3.0). NCMD and DCMD are commands *to* edge nodes and devices.
- **Findings**: a broker that accepts anonymous or shared credentials, TLS absent on 1883, topics that allow
  any client to publish to command topics, retained command messages, birth certificates that expose the full tag
  model.
- **Active class**: connecting to a production broker and subscribing is a read on a live system; a wildcard
  subscription (`#`) on a busy plant broker is a volume event (`noise`). Publishing to any `*CMD` topic is a write.
  Prefer the capture, or a mirrored broker the operator provides.

## LoRaWAN and Zigbee (radio layer)

Passive radio work follows `skill_ref('hardware-methodology', 'rf-rfid-nfc')` for scoping and hardware: only owned or
authorised devices and gateways, scoped by device address (DevEUI, Zigbee PAN ID and extended address).
Wireshark's `lorawan` and `zbee_nwk` dissectors read captures. Answer: key provisioning method (OTAA vs ABP with
static keys; Zigbee default trust-center link key or install codes), frame-counter handling, and whether a gateway
backhaul is exposed. Joining a network or replaying a frame to a live device is a `state-change` and, on a process
network, a `destructive` gate.

## Next steps

- Device model and firmware identified → advisory check through the `cve` helper (`references/protocols.md`,
  cross-protocol notes).
- A finding to place in the ATT&CK for ICS matrix → `references/attack-ics-mapping.md`
- Exposed-service discovery and tooling → `references/exposure-and-tooling.md`
- Firmware obtained → `skill_ref('binary-methodology', 'firmware')`
