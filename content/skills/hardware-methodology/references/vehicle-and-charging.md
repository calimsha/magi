# EV Charging and Vehicle Interfaces

Operator-provisioned tools used here: check `command -v nmap`, `command -v tshark`, `command -v candump`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `hardware-methodology` and `references/authorization-safety.md`. The authorization names the charger,
vehicle or dongle. A DC charger carries lethal voltage and a vehicle can move: the operator makes every connection;
never a public charger, a vehicle in use or one on a road; no power transfer without a bench safety line for it. On a
vehicle's bus nothing is sent except a scan tool's standard OBD-II reads (below); any other frame is a bench test.

## The charging cable is a network

**Assumption:** the cable carries only charging signalling, protected end to end. The charger's controller listens on
that link as on any LAN, and whoever holds the plug is on it.

**Signal:** a CCS or NACS DC charger speaking ISO 15118 or DIN 70121: car and charger exchange IP over HomePlug powerline
on the pilot line.

**Where:** on the cable side, SSH, an unprotected MQTT broker, a configuration UI with command execution after login;
test TLS (below).

**Test:** an EV-side HomePlug modem or EV simulator (the operator's) on an authorized charger taken out of service. The
simulator holds the pilot signal and starts the session; the link appears as an Ethernet interface. A charger may end a
session that stays silent: note how long the link lasts before planning a scan over it.

```bash
tshark -i <if> -w /workspace/evidence/<unit>-v2g.pcapng     # keep running: discovery and session setup
ping -6 -c 3 'ff02::1%<if>'                                 # who answers on the link (IPv6 link-local)
nmap -6 -sT -Pn -p- --max-rate 100 'fe80::<addr>%<if>'      # that one charger only
```

TLS is something the car asks for: in the discovery exchange (UDP to `ff02::1` port 15118) the simulator's request must
carry security byte `0x00` (TLS). An answer of `0x10` (none), or no answer to that request but one to a plain request,
is a charger without TLS; a session opened after a plain request shows nothing. Rights: active reads, `state-change` (the
session reaches a live controller: ask its operator beforehand how a fault is cleared, and have him check the charger
after); logging in to a found service is `cred-use`.

**Proof:** a service answering over the cable; TLS asked for and refused, then the session carried in the clear.

**Not it:** services on the charger's back-end or OCPP side (another surface, the web and internal skills); a link that
passes nothing but the charging session.

**Siblings:** the powerline modem's own firmware (record its version), one credential across a site's chargers, the car's
end of the same link.

## A dongle on the bus with a radio

**Assumption:** an electronic logging device, fleet tracker or diagnostic dongle only reads the vehicle and reports. The
bus does not authenticate senders, so whoever takes the dongle over the air can speak on it.

**Signal:** a unit on the OBD-II or J1939 connector with BLE, Wi-Fi or cellular.

**Test:** an owned dongle powered on the bench, no vehicle: its radio services and default or fleet-wide credentials
(`skill_load('wireless-methodology')`), update authenticity (`references/boot-update-trust.md`), and, read statically,
whether a remote message reaches the bus-send path. A vehicle bus is only listened to:

```bash
ip link set can0 type can bitrate 250000 listen-only on && ip link set can0 up   # J1939: 250000, or 500000 on newer trucks
ip -details link show can0                                                       # must show LISTEN-ONLY
candump -L can0 > /workspace/evidence/<unit>-can.log                             # OBD-II cars: usually 500000
```

An adapter that refuses `listen-only` is not connected to a vehicle: it would acknowledge and flag errors on the live
bus. On a bench a listen-only sniffer acknowledges nothing, so the dongle needs a second active node to talk to.

**Proof:** access over the radio with a credential the owner never set; on the bench bus, frames a remote command caused
(the operator sends it, `state-change`).

**Not it:** a radio side that serves only the dongle's own logs; a port behind a gateway that drops foreign frames.

**Siblings:** head units and telematics modules; aftermarket BLE remotes (`skill_ref('wireless-methodology', 'bluetooth')`);
the fleet's cloud API (`skill_load('web-methodology')`).

## The inspection trusts whatever answers on the port

**Assumption:** an emissions or inspection scan reads the engine controller's true state. A device or modified software
between the connector and the controller can answer "ready".

**Signal:** a pass or fail decided from OBD-II readiness monitors alone.

**Test** (stationary authorized vehicle, the operator's scan tool; requests are frames on the bus, `state-change`): read
readiness (mode 01 PID 01), test results (mode 06), warm-ups and distance since codes were cleared (mode 01 PIDs 30 and
31, hexadecimal), and calibration ID and verification number (mode 09). Never mode 04, which clears codes and
readiness, or mode 08, which drives components. The finding is the missing cross-check: which of these the process never
compares.

**Proof:** the inspection equipment accepts "ready" from an OBD-II simulator on the bench whose other values contradict
it. A road vehicle is not altered to show it.

**Not it:** an incomplete monitor after a battery change; a vehicle that does not support a PID.
