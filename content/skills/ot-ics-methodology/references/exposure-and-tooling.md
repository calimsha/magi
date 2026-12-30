# Exposure Triage, Safety Systems, Historians, Engineering Stations, Gateways, Tooling

Scope: finding which of the client's industrial services are reachable from the Internet without touching them,
handling safety instrumented systems, inspecting historians, engineering workstations, remote-access gateways and
supervisory controllers, and which tools sit behind which gate. All passive or offline until the ROE says otherwise
(`references/safety-and-scoping.md`).

## Internet-exposed ICS triage (third-party indices only)

Question: which devices and remote-access services of the client's ranges does the Internet already see?

1. **Ranges first.** The client's ASNs and netblocks (from the brief, RIR records, or
   `skill_ref('osint-methodology', 'search-and-index-tools')`). A query outside those ranges is out of scope even
   when the index returns it.
2. **Query the index, not the device.** Stored results only:
   `/opt/tools/recon-ng/venv/bin/shodan stats --facets port net:<cidr>`, then `shodan host <ip>` for the stored banners of an address;
   in Censys or FOFA, the netblock plus `services.port` or `port=` filters. The index's scan-now and rescan features
   probe the device: not used. Search the industrial protocol ports, web HMIs and remote-access services (RDP, VNC,
   vendor VPN gateways).
3. **Identify product and version from the stored banner** (vendor, model, firmware, certificate subject). A bare
   open port is an exposure; a banner with a firmware version is a lead for the advisory check.
4. **Rank by reach and exploitation evidence.** Order: remote-access services and HMIs with a login page; engineering
   or protocol services that accept control; read-only telemetry. Then look up each product in CISA's KEV catalogue
   (`https://www.cisa.gov/known-exploited-vulnerabilities-catalog`) and CISA ICS advisories through the `cve`
   helper (`skill_ref('cve-research', 'sources')`). KEV membership says exploited in the wild for that product; it
   does not say the client's device is vulnerable until the exact model and firmware match the advisory.
5. **Record**: address, port, product, version, index, snapshot date and query. Every item is a snapshot (grade B for
   its date, `skill_ref('osint-methodology', 'collection-cycle-and-grading')`): "exposed on <date> per index X",
   never "exposed now".

Completion: each client range queried, results recorded or "no hits" dated, and every exposed service has a product
(or "unidentified") and a KEV/advisory line.

## Safety instrumented systems (SIS)

A SIS (IEC 61511, base IEC 61508) brings the process to a safe state; it is not a target for any active technique
in this skill.

- **Identify, never probe.** Passive evidence only: controller models and firmware from vendor-specific traffic or
  asset lists, safety-controller engineering software, network reachability to the safety segment (the capture
  shows who speaks the proprietary engineering protocol, and from where).
- **The finding is reachability and authentication**: a route from the IT zone or from the basic process control
  system's network to the SIS engineering port, a shared engineering workstation for control and safety, or a
  key-switch left in program mode (a physical-state fact the client's operators confirm; never test it).
  Reference: TRITON/HatMan (CISA AA22-083A).
- **Rating.** A path to the SIS ranks above every other segmentation finding. The hand-back says so first.
- **No active work, no write test, no firmware read.** An approval for the rest of the OT zone never extends to the
  SIS; a ROE line that names it is escalated to the operator before anything runs.

## Historians and engineering workstations

Both sit at Purdue level 3 and are Windows hosts (technique skill `internal-methodology`); nothing here goes online
with a controller.

**Historian** (OSIsoft/AVEVA PI, GE Proficy, Wonderware-class, OPC historians):
- Passive and read-only: which clients query it, whether the interface ports are reachable from the enterprise zone,
  version against the advisory list, authentication mode (Windows integrated, local accounts, anonymous),
  the service accounts of the data collectors, and whether it holds credentials for the data sources.
- A historian mirror in the DMZ is the usual IT/OT crossing: test it as the main segmentation subject
  (`references/safety-and-scoping.md`). Reading its stored process data with an account the ROE gives is a read;
  nothing writes tags back.

**Engineering workstation (EWS)**:
- Inspect with the Windows references (`skill_ref('windows-host-methodology', 'windows-privesc')`,
  `skill_ref('windows-host-methodology', 'windows-cred-stores')`) for local privilege, stored credentials and remote-access tools.
- **Project and logic files are the high-value read-only artefact**: copies of PLC projects on file shares, backups,
  and the engineering software's own credential and connection stores reveal the controllers it reaches, protection
  levels and passwords. Analyse **copies, offline**.
- **Never open the engineering software and connect.** "Go online", "upload from device" and "compare with
  controller" are controller sessions, and a vendor tool may connect on opening a project. The assessment ends
  where a controller session would begin.
- Finding classes: engineering software reachable from IT, shared local administrator, project files without access
  control, USB and removable-media policy, dual-homed hosts spanning zones.

### Interlocks read from the program itself

**Assumption:** telling whether the logic can reach an unsafe state needs the live controller or its source. Compiled PLC
logic can be recovered as state machines offline.

**Signal:** compiled programs or project backups on an engineering share, and a documented interlock nobody has checked
against them.

**Test** (offline copies only): for each hazardous output list what permits it; for each input on that path see whether
the program checks range, plausibility, staleness and sensor fault, or takes the value as true; compare with the
interlock description. Recovery tools are research grade: ask by name, or read exported logic.

**Proof:** a path in the program from an input value to the output in a state the process documents forbid, labelled
"from program analysis, not run".

**Not it:** a check done by a hardwired interlock or the SIS outside this program; a copy that is not the running
version.

## Remote-access gateways

**Assumption:** the vendor's OT VPN router, with keys in a hardware security module, is a boundary whose secrets and
sessions cannot be taken. A rooted device can have the module use keys it cannot read (which can decrypt the firmware),
stored passwords may use a key fixed in the firmware, and a vendor that signs a certificate naming another device's
serial number hands over that device's VPN session.

**Signal:** a cellular or VPN router with a vendor cloud at the plant edge (eWON/Talk2M class).

**Read:** model and firmware from the asset list, the capture or the stored index banner (one request to its web page is a
ROE-confirmed active read); vendor advisories; who reaches its management interface; whether a session into the plant
needs a second factor, is logged and ends.

**Proof:** management reachable beyond the operator, or a tunnel left standing; firmware listed in an advisory is
reported as a version match, not exercised. The attacks themselves run on a lab unit (`destructive`), never the plant's
gateway.

**Not it:** a weakness of the cloud portal's login alone (web skills).

**Siblings** (ask the same questions and test each): other vendors' remote-access clouds, jump hosts,
cellular modems in cabinets.

## Supervisory and building controllers

**Assumption:** the controller's web API enforces its login, so having no default password means it is authenticated. A
Lua check can return an empty table, which counts as true, for an unknown authentication mode, and a daily administrator
password can derive from a fixed seed, the MAC address and the date; either leads to root and to commands on the field
controllers.

**Signal:** a refrigeration, HVAC or site supervisor with an embedded web server (Lua or CGI) and serial Modbus or
similar behind it. Its web interface commands the field bus.

**Test:** offline first: in the firmware, what the login check returns for a mode it does not know, and how passwords
are derived. On the live controller (ROE-confirmed active read, one device, one request each, no retry), a status route
without credentials and with a made-up login mode:

```bash
curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' 'https://<ctl>/<status-route>'    # baseline: refused
curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' -H 'Authorization: Basic <base64 with a made-up mode>' \
  'https://<ctl>/<status-route>'
```

Take the route and the header's exact layout from the interface's own requests or the firmware. A GET is not proof that
a route only reads: use one the firmware or the interface's own status page shows to be a read, or leave it to a lab unit.
Password derivation is searched in the firmware offline. Logging in with a derived password is `cred-use`; injection
checks and anything that sets a point run on a lab unit only.

**Proof:** data returned where the baseline was refused.

**Not it:** a status page meant to be open; an error page served with 200.

**Siblings** (ask the same questions and test each): UPS network cards, building-bus web gateways,
chargers' web interfaces.

## Tools and the gate each one sits behind

| Tool | Use | Gate |
|---|---|---|
| `tshark`, Wireshark, `tcpdump` | capture and offline census | none on an operator tap |
| Zeek with CISA ICSNPP parsers (https://github.com/cisagov/icsnpp) | offline protocol logs from a pcap: BACnet, ENIP/CIP, S7comm, GE-SRTP, FINS, HART-IP, EtherCAT, OPC UA binary, others | none (offline) |
| `nmap` NSE: `modbus-discover`, `s7-info`, `enip-info`, `bacnet-info` | one device identification each | ROE-confirmed active read; one device at a time |
| `pymodbus` client (API changes between its major versions: read `pip show pymodbus` and its docs first) | read function codes 1–4 and 43/14 | ROE-confirmed active read |
| `python-snap7` | S7 read-only calls (identification, data-block reads) | ROE-confirmed active read |
| `cpppo` / `pycomm3` (EtherNet/IP) | CIP identity and tag reads | ROE-confirmed active read |
| `BAC0` (BACnet) | Who-Is scoped to a device list, ReadProperty | ROE-confirmed; Who-Is is a broadcast |
| `opendnp3` or a DNP3 master library | class 0 read polls | ROE-confirmed active read |
| plcscan-class scripts, Metasploit auxiliary scanner modules, Industrial Exploitation Framework | identification sweeps | Operator-provisioned only; a sweep is a network-wide active probe (`noise`) and these frameworks also ship write and stop modules: only the read/scan modules are within reach, and the module is read first |

Rules for every row: one device, one probe class, rate-limited; passive baseline before and after; stop on any
anomaly. A client or module offering write, stop, download or exploit functions is never run in a mode that
reaches them (`destructive` gates with the ROE's line and a recorded revert, `record_cleanup`). A missing tool is a
prerequisite to hand back (`rules/core.md` §5).

## Next steps

- Exposed device product and version found → the `cve` helper with the exact model and firmware
  (`references/protocols.md`, cross-protocol notes).
- A finding to label → `references/attack-ics-mapping.md`
- Windows host work on a historian or EWS → `skill_ref('internal-methodology', 'recon')`
- Firmware or project file obtained → `skill_ref('binary-methodology', 'firmware')`
