# Bluetooth & BLE — Enumeration, GATT, Pairing

Scope/ROE: BLE scanning is radio-layer discovery under the Wi-Fi discipline: scope names the devices that are yours
to test; every other discoverable device is `out-of-scope` (`rules/core.md` §1), recorded at most. Pairing writes
state to a device (`state-change`, `rules/core.md` §2) and can disrupt one in use (smartwatch in session, medical
device): gate it explicitly. Recovered keys/tokens (link keys, bonds) are evidence files (`rules/core.md` §7/§8).

## Adapter and setup

BLE work needs a Bluetooth adapter passed through to the pod (operator prerequisite): `hciconfig`/`bluetoothctl
list` shows it. Enable it without becoming discoverable (`btmgmt power on`).

## Enumeration

```bash
bluetoothctl --timeout 15 scan on        # classic + LE discovery, bounded duration
hcitool lescan                            # LE-specific listing
btmgmt find                              # device discovery via mgmt API
```

- Record: BD_ADDR, name/class (classic), advertised service UUIDs and manufacturer data (LE: often device type and
  firmware version), signal strength.
- **Bound the scan duration**: continuous scanning on a client site is a `noise` consideration; run discovery
  bursts.
- Parse advertising data with an installed tool (`bettercap`/`bleah`-class, or `tshark` on a `btsnoop`/hci log), not
  a hand-rolled parser (`rules/core.md` §5).

## GATT review (BLE)

Once the target is identified (and pairing/permission rules allow connection), enumerate its GATT profile:
services, characteristics, descriptors and permission bits (read/write/notify, authentication/encryption flags):

```bash
bluetoothctl connect <addr> && gatt.list-attributes   # bluetoothctl is a console — drive it in a session
# dedicated tools (if installed): bleah, bettercap ble.recon, gatttool-class
```

Per characteristic:

- **Unauthenticated reads**: values exposed without a bond (serials, telemetry, user data, position).
- **Writable without protection**: writes accepted from any client; one that changes device state (actuator,
  configuration) is the impactful case, and *demonstrating* it is the `state-change` gate item.
- **Notify/indicate without a bond**: a passive-listening finding (exfiltration by proximity).
- Compare against the *intended* protection: a characteristic whose firmware or companion app (`mobile-methodology`)
  expects encryption but whose attribute flags don't enforce it is the strongest BLE finding shape.

## Pairing weaknesses

- **Pairing mode inventory**: legacy (static/PIN) vs LE Secure Connections vs Just Works; the method decides the
  attack classes:
  - Just Works has no MITM protection by design: note it as the device's trust model; demonstrate interception
    only behind an explicit gate (it writes a bond to both ends).
  - Legacy/static PIN: a fixed guessable PIN (`0000`/`1234`-class) is the finding; pairing attempts are
    `state-change` and repeated guessing is `noise`.
- **Method confusion**: numeric comparison and passkey entry both promise MITM protection, but an attacker in the middle
  can run one with each side, so the user reads a number on one device and types it into the other, completing both
  pairings. It applies to Secure Connections too.
  Signal: one device can show a number and the other can take one typed in, with prompts that do not say which method is
  running. Review the IO capabilities in the captured pairing request/response (unauthenticated: an attacker can change
  them) and both prompts; a live relay is a lab test on owned units, asked for by name.
- **Key reuse across a fleet**: identical LTK/static material across devices means one compromise generalizes; say
  so in the severity framing.
- **Link-key recovery**: stored link keys on a compromised host or handset (`internal-methodology` postex) replay
  the bond without re-pairing; record the key as an evidence file.

## Home-made security over an unpaired link

**Assumption:** a BLE remote or digital key is protected by Bluetooth pairing. The link is open to anyone, so all
protection is the vendor's own protocol.

**Signal:** the app connects without pairing (no `btsmp` and no link-layer encryption start in the capture: a bonded
link pairs once and later only encrypts), writes commands to a characteristic and does its own login or encryption:
aftermarket vehicle remotes, locks, garage openers.

**Test** (owned module and phone): sniff the same command twice and compare the written bytes; read the app's protocol
(`skill_load('mobile-methodology')`) for a fixed key, constant nonce or missing counter. Replaying is `state-change`, on
a bench module or a stationary vehicle the operator attends; choose lock or lights, never engine start or immobilizer:

```bash
gatttool -b <addr> -t random --char-write-req -a <handle> -n <captured-hex>   # -t public if it advertises so
```

**Proof:** the module acts on a replayed or self-built write with no bond.

**Not it:** bytes that change each time and a replay the module rejects; being discoverable.

**Siblings:** one key across a product line; public BLE location databases make such targets findable.

## Matter devices and hubs

**Assumption:** the vendor's app shows who controls a Matter device and everything it can do. Each ecosystem that
commissions the device adds its own fabric, and vendor apps can lose controls and monitoring the device exposes.

**Test** (owned device; joining it is `state-change`; `chip-tool` is not in the image: operator-provisioned, `command -v chip-tool`). The owner's app opens a pairing window
for a second ecosystem and gives a temporary code; the device stays in its first fabric:

```bash
chip-tool pairing onnetwork <node-id> <setup-pin>                                   # <node-id>: any unused number
chip-tool operationalcredentials read fabrics <node-id> 0 --fabric-filtered false   # every fabric, not only this one
chip-tool pairing unpair <node-id>                                                  # undo: removes this fabric only
```

**Proof:** an administrator fabric or a device function the app neither shows nor lets the owner remove.

**The hub** is the unit worth the effort: it holds the Zigbee, Thread, Matter and Wi-Fi credentials. Test its storage,
secure boot, TrustZone and API (`skill_load('hardware-methodology')`). Fuzzing Matter messages can leave a device
unusable: owned spare units only.

## Sniffing and active BLE tests (owned devices, in order)

Passive findings (unauthenticated reads, pairing mode) come first and are often complete. Anything beyond them runs
against an **owned device or the client's lab unit named in the ROE**, never against a device someone is using, and
each step that transmits to a device is `state-change` (`rules/core.md` §2).

1. **Capture a connection** (passive, receiving only). Dedicated sniffer hardware is operator-provisioned
   (`command -v` first): Nordic's nRF Sniffer for Bluetooth LE on an nRF52840 dongle feeding Wireshark, Sniffle on a
   TI CC26x2/CC1352 board, or Ubertooth One. A sniffer must be in range when the connection is *established*
   (advertising channels first, then it follows the hop sequence); a connection already in progress is usually
   lost. Record the pairing method visible in the capture (`tshark -Y "btsmp"`).
2. **What the capture tells you.** LE Legacy Pairing derives its key from a short temporary key (six digits for a
   passkey, zero for Just Works), so a captured pairing exchange lets an offline tool recover the link key;
   `crackle` is the standard tool. That is offline key recovery by exhaustive search: raise the operator's `crack`
   gate on the capture file before running it (`rules/core.md` §2). LE Secure Connections (ECDH) does not fall to
   passive capture. A device that pairs in legacy mode is the finding; the recovered key goes to an evidence file.
3. **Known-vulnerability check before any exploit.** Most research findings are implementation or specification
   flaws answered by a version check against the vendor advisory, which needs no transmission:
   - SweynTooth (2019): link-layer bugs in vendors' BLE SoC SDKs (crashes, deadlocks, security bypass; e.g.
     CVE-2019-16336, Cypress PSoC 4 BLE): check SDK and firmware version.
   - BLESA (2020): reconnection spoofing; a bonded client that accepts unauthenticated data after reconnect is the
     observation (CVE-2020-9770 is Apple's fix, iOS 13.4).
   - Classic BR/EDR: KNOB (CVE-2019-9506, negotiable low key length), BIAS (CVE-2020-10135), BLURtooth
     (CVE-2020-15802), BLUFFS (CVE-2023-24023) are specification-level; the finding is Bluetooth version and
     OS/firmware patch level against the vendor advisory, plus whether a minimum encryption key length is enforced.
4. **Active confirmation (lab only, gated).** Replaying, injecting into or relaying a connection (`btlejack`-class
   and GATT-proxy man-in-the-middle tools such as GATTacker or BtleJuice) is confirmed on the owned unit with an
   owned peer, against a bond created for the test, with the bond removed at the end (`record_cleanup`). A
   malformed-frame fuzzer against a device can brick it: not run on a unit the client needs.
5. **Findings and evidence**: the pairing method, whether the characteristic permissions match the intended
   protection (GATT review above), the stack and firmware version with the advisory it maps to, captured keys as
   evidence files, and what was and was not transmitted.

## Classic Bluetooth and limits

- Classic Bluetooth (non-BLE) is a different, older surface (RFCOMM, OBEX, SDP, headsets, car kits): enumerate the SDP
  records for exposed services, record the version and pairing mode (Secure Simple Pairing and Secure Connections
  versus legacy PIN), and do the patch-level check in step 3.
- Car kits, head units and phones also carry implementation flaws no version table lists: test them with a test
  framework (BlueToolkit); message access (MAP) is one surface. Ask for the framework by name; owned units only.
- BLE interception (advertising hijacking, GATT MITM) needs hardware and positioning that not every pod has:
  hand back the exact prerequisite rather than substituting the wrong adapter.

## Next steps

Firmware obtained from a BLE device (OTA update pulled, firmware image extracted) →
`skill_ref('binary-methodology', 'firmware')` for the unpacking workflow. The
companion mobile app of a BLE device → `mobile-methodology` (its decompiled source
often documents the GATT protocol and any keys). A BLE-provided foothold into a network
(a BLE-to-cloud bridge device) → `internal-methodology` for the network-side work.
A BLE device or bridge that reaches process-control equipment →
`skill_ref('ot-ics-methodology', 'safety-and-scoping')` before sending anything beyond passive
enumeration.
A device on the bench whose debug interfaces, flash or SoC need teardown → `skill_load('hardware-methodology')`.
Captured pairing material to be recovered by search → the `crack` gate and
`skill_ref('password-auditing-methodology', 'authorised-offline-audit')`.
