# Safety & Scoping — Passive-First Method, Purdue Model, Segmentation

Scope/ROE: gate kinds are `rules/core.md` §2's:
passive capture = none, active reads/queries = ROE-confirmed (and `noise` on rate), writes = `destructive`
(auto-approved only in `ctf` mode), new devices = `new-host`.

## The safety hierarchy (read this before any command)

1. **No action that can affect the process without an explicit ROE line for it.** "The process" = anything a
   PLC/RTU/controller can actuate; when unsure whether a probe can affect it, it can.
2. **Passive first, active second, writes last and only gated.**
3. **One device at a time, rate-limited, when active work is ROE-permitted.**
4. **Stop on anomaly.** A device that resets, drops or behaves oddly ends that thread: surface it in the hand-back
   as a possible process impact (a *safety* signal, not the `rules/core.md` §9 dead-end discipline); the operator
   may need to check the process.

## Passive inventory (the default mode)

A span/mirror port or existing tap, provided by the operator (reconfiguring a plant switch is a `state-change`
gate: the operator does it):

```bash
# capture to file — offline analysis keeps the live exposure to zero
tcpdump -i <tap-if> -w /workspace/recon/ot-passive.pcap
# protocol census from the capture (tshark dissectors — none of these touch the wire)
tshark -r ot-passive.pcap -Y "modbus" | head
tshark -r ot-passive.pcap -Y "s7comm" | head
tshark -r ot-passive.pcap -Y "bacnet" | head
tshark -r ot-passive.pcap -Y "cip" | head
tshark -r ot-passive.pcap -Y "dnp3 || opcua" | head
```

From passive traffic alone, record with `record_map` (`rules/core.md` §7):

- **Device census**: IPs/MACs, vendor OUIs, protocol pairs, function codes in use: the device list and behaviour
  baseline.
- **Model/firmware** where protocols leak it (S7comm and BACnet identify devices in ordinary traffic; see
  `protocols.md`).
- **Master/slave relationships**: who polls whom: the control architecture as observed and the natural
  segmentation map (IPs that *should* never speak but do are a zero-risk passive segmentation finding).
- **The write baseline**: which devices routinely receive writes (a controller commanded by its HMI is normal; an
  *unexpected* writer is a finding lead).

## Purdue model mapping (the trust-boundary template)

Map observed devices to levels, then assess boundaries against it:

| Level | What lives there | Boundary that matters |
|---|---|---|
| 0–1 | Field devices (sensors, actuators, drives), controllers (PLCs/RTUs) | process safety; nothing outside L2 should reach these |
| 2 | Supervisory (HMIs, SCADA servers, local historians) | the control zone's edge |
| 3 | Site operations (engineering workstations, domain services, plant historians, OPC servers) | the OT zone's edge — where IT-side hardening shows up |
| 3.5/DMZ | Historian mirrors, patch/AV servers, jump hosts | the IT↔OT crossing: the segmentation test's main subject |
| 4–5 | Enterprise IT | must never route to L≤3 directly |

The model is descriptive: the *finding* is a boundary the client's own policy says exists but doesn't, and
Purdue-level claims in a report must match observed evidence, not the diagram.

**IEC 62443 zones and conduits** are the segmentation vocabulary clients often cite: a *zone* groups assets with
shared security requirements, a *conduit* the communication paths between zones. Purdue stays the descriptive map;
zones/conduits are the client's *policy* boundaries.
- Ask for the client's zone/conduit model before the segmentation test; if none exists, say so and test against
  Purdue and the stated ROE.
- Word a boundary finding against it: "conduit A→B is documented to permit only X;
  observed path permits Y from position Z", with the capture/route as evidence.
- Standards mapping (assigned target security levels, per-requirement compliance) only when
  the engagement asks for it; untested requirements stay untested, no compliance claim.

## IT/OT segmentation testing (where the main findings usually are)

From the **IT side** the tests are network-layer and don't touch process
devices:

- Reachability from the IT position to OT addresses: a *route* is the finding; document the path, not the payload.
- DMZ integrity: enterprise↔plant flows that bypass the DMZ (direct routes, firewall
  rules permitting enterprise→L2 directly).
- Outbound from OT: PLCs/HMIs reaching the Internet (update channels, remote access
  tools), testable with minimal plant interaction.
- Wireless bridges into the OT zone → `wireless-methodology` for the radio layer
  (`skill_ref('wireless-methodology', 'wifi-recon-enterprise')`), applied with this skill's gating once
  packets can reach process devices.
- Remote-access tooling (jump hosts, vendor VPNs, AnyDesk-style agents on engineering
  stations) — the enterprise→plant path; test the IT side fully
  (`internal-methodology`/`web-*` as applicable), the OT side passively.

Segmentation findings are rated on *what the path reaches*: a route to a
safety-instrumented-system PLC outranks a route to a plant-floor printer.

## Fragile-device rules (active work, ROE-permitted)

- One device, one probe class at a time; passive baseline before and after.
- Plain `nmap` (`-sT`/`-sS` top-ports or a protocol's port list) before any `-sV`/`-A`/NSE run; `-sV` probes can
  crash some stacks.
- Prefer one well-formed protocol read (a Modbus read, a BACnet ReadProperty) over a port scan.
- Never: SYN floods/wide port ranges, brute-force banners, or malformed frames ("fuzzing" a live PLC is a
  write-class action by outcome).
- Modbus: read-only address-space scans are fine, but some legacy devices fault on *rapid* reads: pace them.

## Gate cheatsheet (this skill's operational mapping)

| Action | Gate (`rules/core.md` §2) |
|---|---|
| Passive capture on an operator-provided tap | none |
| Installing/starting a monitoring agent on an OT host | `state-change` |
| Active read/enum against a PLC/RTU/HMI | ROE-confirmed + `noise` at volume |
| Coil/register write, tag/setpoint write, PLC stop/start, program download, mode change | **`destructive` — auto-approved only in `ctf` mode** (`rules/core.md` §2); ROE line + gate + revert plan (`record_cleanup`) |
| A new device found off the current coverage rows | `new-host` (`roles/handler.md` "Gates and new hosts") — the coordinator allocates; a *new PLC* is never self-assigned |
| Recovered protocol credentials (OPC UA logins, HMI creds) | evidence files + `record_cred` (`rules/core.md` §7/§8); use is `cred-use` |
| Offline cracking of a recovered controller or project password hash | `crack` — the operator's alone in every mode, but for a word list the rules of engagement name (`rules/core.md` §2); the operator's decision follows `skill_ref('password-auditing-methodology', 'authorised-offline-audit')` |
| Any active step against a safety instrumented system | not a gate: the operator decides outside the ROE's general approval, and the default is none (`references/exposure-and-tooling.md`) |
| Scan-index lookups of the client's ranges, offline project-file or pcap analysis | none (third-party data and local files; never the index's scan-now feature) |
