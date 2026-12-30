---
name: ot-ics-methodology
description: "Plant and building control networks: PLCs, HMIs, historians, engineering stations, Modbus, S7, CIP, DNP3, BACnet, OPC UA; passive first, safety-gated. Covers Modbus/TCP, S7comm, EtherNet/IP-CIP, DNP3, BACnet, OPC UA, IEC 60870-5-104, IEC 61850, PROFINET, EtherCAT, FINS, MELSEC, GE SRTP, CODESYS, HART-IP, MQTT/Sparkplug (device identification, read-only function codes, unsafe writable/controllable points), HMI, historian and engineering-workstation attack surface, safety instrumented systems (identify, never probe), Internet-exposed ICS triage through scan indices and CISA KEV, MITRE ATT&CK for ICS mapping, Purdue model / IT-OT segmentation validation, and passive-first process-safety gating where active scanning needs explicit ROE and any write (coil/register write, PLC stop, program download, mode change) is a never-relaxing destructive gate. Use when the target is a process control network, PLC/RTU/IED inventory, building automation, SCADA lab, or an IT/OT segmentation assessment."
cwe: [CWE-287, CWE-306, CWE-319]
---

# OT/ICS Methodology — Process-Safety-First Industrial Testing

Operator-provisioned tools used here: check `command -v mbtget`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

**Routing**: this skill owns the *process control network*: PLCs, RTUs, HMIs, engineering workstations, historians
and the protocols between them. At the boundary: an HMI's web interface is `web-methodology`, a Windows engineering
station `internal-methodology`, plant AD `ad-methodology`, PLC/IED firmware reversing
`skill_ref('binary-methodology', 'firmware')`.

**Process safety is the first rule, ahead of every finding.** An OT network controls
physical processes; the wrong packet is a *production incident* (equipment damage, environmental release,
safety-instrumented-system interference). Consequences:

1. **Passive first, always.** Passive capture and analysis (Wireshark/tshark on a span/mirror port or an existing
   tap the operator provides) identifies devices, protocols and function-code traffic without touching the
   process. This is the default mode of the whole skill.
2. **Active scanning needs explicit ROE.** Even *read* enumeration (an nmap NSE probe, a poll) interacts with a
   fragile device: the ROE must say active work is allowed, and on which devices/segments. No ROE for active →
   passive only, stated in the hand-back.
3. **Any write is a `destructive` gate** (auto-approved only in `ctf` mode; `rules/core.md` §2): coil/
   register writes, PLC stop/start, program download/upload, mode changes, tag writes,
   setpoint changes. Prefer the read-only function
   codes; a write test is justified only when the ROE explicitly calls for it, and it
   ends with the demonstrated revert (`record_cleanup`).

**Fragile-device warning**: PLCs, RTUs and field devices crash on traffic IT shrugs off (aggressive port scans,
unexpected frames, even a flood of legitimate reads), and may not come back cleanly. Rate-limit everything, skip
OS/service detection where the banner isn't needed (`nmap` without `-A`/`-sV` first), scan one device at a time,
and prefer one well-formed protocol read over a general-purpose scanner. A device that misbehaves (watchdog reset,
service drop) → stop and surface it immediately.

## Method (Purdue-ordered, passive→active)

1. **Inventory passively** (`references/safety-and-scoping.md` first, always): Wireshark/tshark dissectors on the
   capture point identify protocols, devices and the read/write traffic baseline; model/firmware from protocol
   banners (passive). Record with `record_map` facts (`rules/core.md` §7).
2. **Map the Purdue levels** (`references/safety-and-scoping.md`): what sits at each level, where the capture point
   is, and where the trust boundaries *should* be per the reference architecture. This map drives segmentation
   testing.
3. **Protocol-level assessment** (`references/protocols.md`), read-only function codes first (Modbus reads, CIP
   list services, S7 read services, BACnet read properties): enumerate what is *readable* (process values,
   programs, configurations) and *writable* (coils/registers, tags) per the reference's function-code tables. A
   device that accepts a write without authentication is the finding, *documented*, not demonstrated, unless the
   ROE's write test is explicitly gated through.
4. **Active enumeration, ROE-permitted** (`references/protocols.md`): nmap NSE
   (modbus-discover, s7-info, bacnet-info, enip-info — if installed), protocol
   clients (pymodbus-class), one device at a time, rate-limited.
5. **IT/OT segmentation** (`references/safety-and-scoping.md`): from the IT side, what reaches the OT zone (and
   from OT, what reaches out); network-layer work, with the OT safety rules applying to anything that touches a
   process device.
6. **HMI/engineering-station surface**: a web HMI → `web-methodology` family with OT-aware gating; a Windows EWS →
   `windows-host-methodology` (e.g. `skill_ref('windows-host-methodology', 'windows-privesc')`); plant AD →
   `ad-methodology`. The OT skill supplies the safety framing; the neighbour supplies the technique.
7. **Exposure, safety systems and labelling** (`references/exposure-and-tooling.md`,
   `references/attack-ics-mapping.md`): what the Internet already sees of the client's ranges (index lookups only);
   a safety instrumented system is identified and its reachability recorded, never probed; each finding carries its
   ATT&CK for ICS technique ID(s) and the matrix version.

## Using the references

| Area | Reference |
|---|---|
| Safety/scoping method, Purdue model, segmentation testing, fragile-device rules | `references/safety-and-scoping.md` |
| Per-protocol: Modbus/TCP, S7comm, EtherNet/IP-CIP, DNP3, BACnet, OPC UA (security on included) — read-only codes, write surfaces, tooling | `references/protocols.md` |
| IEC 60870-5-104, IEC 61850, PROFINET, EtherCAT, FINS, MELSEC, GE SRTP, CODESYS, OPC DA, HART-IP, MQTT/Sparkplug, LoRaWAN, Zigbee — passive census, read class, write class by name | `references/extended-protocols.md` |
| Labelling findings with MITRE ATT&CK for ICS technique IDs (matrix version, evidence-to-technique table) | `references/attack-ics-mapping.md` |
| Internet-exposed ICS triage with scan indices and KEV, safety instrumented systems, historians and engineering workstations (PLC programs offline), remote-access gateways, supervisory controllers, the tool-to-gate table | `references/exposure-and-tooling.md` |

## Tools

Passive: `tshark`/Wireshark (`tshark -G protocols | grep -i <name>` confirms a dissector), `tcpdump` (capture to
file for offline analysis: the safe default). Active, if installed (`command -v` first, `rules/core.md` §5): `nmap`
+ NSE scripts (`modbus-discover`, `s7-info`, `bacnet-info`, `enip-info`), `pymodbus` (and `mbtget`-class CLI),
generic Modbus/DNP3/BACnet clients per the reference. Long captures and offline analysis are `job_start` jobs with
output under `/workspace/` (`rules/core.md` §4). A missing tool is a stop-and-surface, not a hand-rolled protocol
client.

## Next steps

| What is seen | The lead's question | Open |
|---|---|---|
| A function the protocol accepts with no authentication | what would it change, stated from the protocol and never tried | `references/protocols.md`, `references/attack-ics-mapping.md` |
| A protocol `references/protocols.md` does not hold | which device is it, by its own identification | `references/extended-protocols.md` |
| A supervisory or building controller, an OT remote-access router, or PLC programs on an engineering share | what does it command, and who reaches it | `references/exposure-and-tooling.md`, before anything else |
| An OPC UA endpoint with security on | does it still admit a stranger | `references/protocols.md` |

PLC/IED firmware obtained (downloaded from the device, itself a gated write-path read, or provided offline) →
`skill_ref('binary-methodology', 'firmware')`. A controller opened on the bench →
`skill_ref('hardware-methodology', 'debug-interfaces')` or `skill_ref('hardware-methodology', 'flash-storage')`.
Windows engineering station inventory →
`skill_ref('internal-methodology', 'recon')`. Cloud-connected historians → the cloud skills. Everything in the OT
zone keeps this skill's gating regardless of which technique skill executes the test.
