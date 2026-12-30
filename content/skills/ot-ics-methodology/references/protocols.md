# OT/ICS Protocols — Modbus, S7comm, EtherNet/IP-CIP, DNP3, BACnet, OPC UA

Further protocols (IEC 60870-5-104, IEC 61850, PROFINET, EtherCAT, FINS, MELSEC, GE SRTP, CODESYS, HART-IP,
OPC DA, MQTT/Sparkplug, LoRaWAN, Zigbee) are `references/extended-protocols.md`; the same rules apply to them.

Scope/ROE: the spine's safety framing applies to every line: write-class function codes are `destructive` gates
(`rules/core.md` §2), auto-approved only in `ctf` mode; check tools with `command -v` first (`rules/core.md` §5).

## Modbus/TCP (port 502)

The minimal, unauthenticated protocol:

- **Reads (safe, ROE-permitted active)**: function codes 1–4 (coils, discrete inputs, holding registers, input
  registers) via `nmap` NSE `modbus-discover` or a `pymodbus`-class client; pace address-space enumeration per the
  fragile-device rules. Other read-class codes: 7, 11, 12, 17, 20, 24, 43/14 (read device identification).
- **Writes (the gate line)**: 5 (write single coil), 6 (write single register), 15 (write multiple coils),
  16 (write multiple registers), 21 (write file record), 22 (mask write register) and 23 (read/write multiple
  registers: it *writes* as well as reads). Code 8 (diagnostics) is control-class: sub-function 0x01 restarts the
  device's communications and 0x04 forces listen-only mode (the device stops answering), so it is no read. A
  vendor-specific code (Schneider Unity's 90, for instance) is engineering-class: passive census only.
  **Any of these against a live PLC is a `destructive` gate.** "Unauthenticated register writes accepted by design"
  is *documented* from the protocol and the ROE's write-test section (Cross-protocol notes).
- **Passive tells**: Modbus is command/response with no identification traffic; the
  census is master/slave IP pairs and function-code usage in the capture. In the capture, any write-class or
  code-8 request from a source that is not the known master is a finding lead (`tshark -r <pcap> -Y "modbus.func_code in {5 6 8 15 16 21 22 23 90}"`).
- **Enumeration with nmap NSE** (`modbus-discover`): reads device IDs (function 43/14), still an active frame:
  ROE-first. The unit identifier (the byte after the length) selects a downstream device behind a gateway: record
  each unit ID a passive capture shows.

## S7comm (Siemens, TCP 102)

- **Identification (passive-friendly)**: S7comm sessions carry CPU model, firmware,
  module identification in ordinary traffic: the SZL (system status list) read is a Userdata PDU (ROSCTR 7),
  function group 4 "CPU functions", sub-function "Read SZL". A passive capture identifies the PLC precisely; the
  `s7-info` nmap NSE (if installed) asks actively.
- **Reads (safe)**: variable reads (job function 0x04 Read Var) and SZL reads — data blocks,
  flags, timers/counters; the census of *what is readable* (program blocks, process
  values, configurations) is the assessment.
- **Writes / control (the gate line)**: write var (0x05 function family), PLC
  stop/start (0x29/0x28 service families), program block upload/download
  (0x1a/0x1b families), mode transitions (run/stop, warm/cold restart).
  **`destructive` gates, no exceptions** — a warm restart on a live controller is a
  process event by definition.
- **Auth reality**: classic S7 has a protection level (read-only/write), with a password on some CPUs; the common
  finding is level 1/2 (unrestricted reads) or a password bypassed by known offline attack classes. Document the
  level; a password attack is `noise`-gated and crash-capable: ROE first.

## EtherNet/IP — CIP (TCP 44818 / UDP 2222)

- **Identification**: List Identity (UDP 2222 broadcast) answers vendor/device/type —
  the `enip-info` nmap NSE (if installed) and the `cip` dissector's identity objects.
  A broadcast on a plant network is a `noise` consideration — one device at a time.
- **Reads (safe)**: CIP Get Attribute All / Get Attribute on identity objects
  (vendor, product, serial), tag/list services on Logix-class controllers
  (list tags/read tags — the readable-data census).
- **Writes / control (the gate line)**: Set Attribute, tag writes, and the
  controller-control path (stop/abort/reset services). **`destructive` gates** —
  tag writes on a Logix controller are process writes.
- **Passive tells**: ENIP/CIP connections in the capture map the controller↔HMI/
  engineering relationships and the tag activity baseline.

## DNP3 (TCP/UDP 20000)

- The power-utility protocol: master/outstation pairs, function codes for read
  (read requests class 0-3), and control (direct operate / select-operate analog and
  binary outputs). **The operate codes are `destructive`-gate territory** — they
  command field equipment (breakers, tap changers).
- Authentication exists in the Secure Authentication version (SAv5) — its absence
  (plain DNP3, unsolicited-response spoofing potential) is the common finding;
  document the traffic's auth mode from the passive capture.
- Passive census: master/outstation IPs, data-link addresses, the scan pattern.

## BACnet (UDP 47808)

- Building automation: Who-Is/I-Am
  exchanges self-identify the whole network, and ReadProperty walks objects.
  **A Who-Is broadcast is a network-wide active probe** — one per engagement, or
  scope it to the operator's device list; the `bacnet-info` nmap NSE (if installed)
  uses these messages.
- **Reads (safe)**: object lists, property reads (device object → building
  description, vendor, firmware; point objects → current values).
- **Writes (the gate line)**: WriteProperty (setpoint changes, schedule overrides,
  commandable object priority writes — HVAC/chiller/lighting control).
  **`destructive` gates**: an overridden setpoint is a physical-plant change even
  when it "looks like a config edit".
- The classic findings: writable objects without the write-property disabled,
  unsolicited COV (change-of-value) notifications to unauthenticated subscribers,
  BACnet/IP routed across what should be an isolated segment.

## OPC UA (TCP 4840, binary/HTTP)

- The authenticated protocol — different finding class than the legacy four:
  - **Transport security**: endpoint security policies (None/Basic128/Basic256/
    Basic256Sha256 + cert trust) — an endpoint advertising `SecurityPolicy: None`
    (plaintext) is a finding; enumerate the endpoint list (the GetEndpoints
    service — an active but non-write query).
  - **Anonymous auth**: endpoints accepting anonymous sessions with read access to
    the address space; the session's browse/read services then census the data
    model (nodes, tags, methods) read-only.
  - **Node writes / method calls (the gate line)**: writing a variable node or
    calling a server method can command the process — **`destructive` gate**, and
    many OPC servers proxy writes to underlying PLCs (a write path you may not see
    end-to-end — the gate applies to the *effect*, not the packet).
- Credentials recovered (OPC UA logins, cert keys) are evidence files +
  `record_cred` (`rules/core.md` §7/§8); use is `cred-use`.

### A secured endpoint that still admits a stranger

**Assumption:** with `None` and anonymous access off, the certificate layer authenticates every client and user. Flaws in
the protocol's own cryptography (signing oracles, padding oracles against signature checks, RSA timing) give
authentication bypasses across implementations and configurations.

**Signal:** RSA-based security policies, and a server reachable across a zone boundary or through a cloud bridge.
Version 1.05 adds a Diffie-Hellman key exchange; a server that speaks it may still offer the RSA policies.

**Read** (ROE-confirmed active read, one server; `asyncua` is operator-provisioned):

```bash
python3 -c 'import asyncio; from asyncua import Client
for e in asyncio.run(Client("opc.tcp://<host>:4840").connect_and_get_server_endpoints()):
    print(e.SecurityMode, e.SecurityPolicyUri, [t.TokenType for t in e.UserIdentityTokens], e.Server.ProductUri)'
```

It opens one channel and asks for the endpoint list: no session, no login, no write. Record policies, token types and
product; take the build from the asset list, then check the vendor advisory. That is reported as exposure. The attacks
themselves send many crafted handshakes: a lab copy of the server only, never the plant's.

**Proof:** the lab copy grants a session without the credential; the vendor's fixed version refuses.

**Not it:** `None` or anonymous access (above); a default password; a server that crashes on a malformed message.

## Cross-protocol notes

- **Protocol census from passive capture first** (`safety-and-scoping.md`), then
  per-device active work — never a network-wide active sweep of the OT zone.
- **The readable-data census is the deliverable**: per protocol, what each device exposes read-only and what is
  writable, written to `/workspace/recon/` and recorded as `record_map` facts (`rules/core.md` §7).
- **Documented, not demonstrated**: for unauthenticated-write findings on live
  process networks, the write *path* (protocol, function code, target device, the
  auth mode) is the finding; the ROE decides whether a controlled write test ever
  runs, behind its `destructive` gate with the revert plan pre-recorded
  (`record_cleanup`).
- **Firmware/ident → advisory check**: a handler gives its `cve` helper (skill `cve-research`) the exact
  model/firmware and the capture it came from (the helper never touches the device); other roles hand the
  fingerprint back. Verify the advisory applies to the exact model/firmware; never quote an unverified CVE. Vendor
  PSIRT/ProductCERT and CISA ICS advisories are the primary sources; `www.cisa.gov` is reachable by the cve helper,
  which reports what it could or could not open for vendor-hosted advisories.
- Modbus/S7/CIP/BACnet/DNP3 deep dive beyond these assessment frames (protocol
  implementation bugs, PLC exploit development) → `binary-methodology` on the
  device's firmware (`skill_ref('binary-methodology', 'firmware')`).
