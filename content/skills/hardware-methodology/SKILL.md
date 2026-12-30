---
name: hardware-methodology
description: "A device or board in hand: UART/JTAG/SWD, SPI flash and eMMC dumps, secure boot and updates, fault injection, EV chargers, vehicle buses, RF, RFID and NFC. Physical-interface testing of owned or explicitly authorized devices under voltage, battery and radio-law safety gates — serial console and bootloader review, debug-port exposure and readout protection, flash/EEPROM/eMMC read-and-hash extraction, secure-boot and update-signature checks, receive-first SDR capture, LF/HF RFID and NFC card review — read-only and trace-first, with the operator doing all physical work. Use when the target is a physical device or its board in hand (consumer/IoT/embedded product, access-control reader or card, sensor), not a firmware image alone (binary-methodology), a BLE/Wi-Fi link (wireless-methodology) or a process-control network (ot-ics-methodology)."
cwe: [CWE-294, CWE-306, CWE-312, CWE-347, CWE-494, CWE-798, CWE-1191]
---

# Hardware Methodology — Physical Interfaces, Storage, Boot Trust and RF

Operator-provisioned tools (the operator may run them on the bench's own machine and return the output file): check `command -v picocom`, `command -v openocd`, `command -v flashrom`, `command -v sigrok-cli`, `command -v i2cdetect`, `command -v mmc`, `command -v rtl_433`, `command -v hackrf_info`, `command -v nfc-list`, `command -v pm3`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

**The pod cannot touch hardware.** Everything physical — opening the case, soldering to pads, clipping onto a
flash chip, measuring voltage, placing a card on an antenna — is done by the operator in the room. The pod's part:
tools that talk to an adapter the operator passed through (`lsusb`, `ls /dev/serial/by-id` show it), software that
analyzes captures, and the hand-back naming the next physical step and the measurement or file to return. A step that
needs hardware not attached goes in the hand-back's `next_objective`
("need a 3.3 V USB-UART adapter on /dev/ttyUSB0, adapter VCC unconnected; return the boot log"), never improvised or assumed done.

**Routing**: this skill owns the *physical and board-level interfaces* of a device in hand. A firmware image (from a vendor
download or from your dump) is unpacked and analyzed by `skill_ref('binary-methodology', 'firmware')`; reverse engineering of
the binaries inside is `skill_load('binary-methodology')`. BLE/Wi-Fi links of the device →
`skill_load('wireless-methodology')`. A device in a process-control zone (PLC, RTU, industrial gateway) →
`skill_ref('ot-ics-methodology', 'safety-and-scoping')` before anything is energized or connected. The device's network
services once it is powered and reachable → `skill_load('internal-methodology')` and the `web-*` skills. A companion app →
`skill_load('mobile-methodology')`; its cloud/API → `skill_load('web-methodology')`, `skill_load('cloud-methodology')`.
An EV charger's cable, a vehicle bus, an OBD-II or telematics dongle → `references/vehicle-and-charging.md`. A verdict
that rests on secure boot, a debug lock or readout protection holding → `references/fault-injection.md` before the
report calls it enforced.

## Method

1. **Authorization and safety first** (`references/authorization-safety.md`): written teardown authorization naming the
   units and the permitted action classes; chain-of-custody intake; the voltage/battery/mains checklist the operator signs off;
   the radio-law gate. No authorization = offline artifacts only.
2. **Observe before touching.** Passive evidence first: operator photographs and part markings, datasheets, FCC filings, vendor firmware downloads (feed `skill_ref('binary-methodology', 'firmware')`).
3. **Debug interfaces, listen-only first** (`references/debug-interfaces.md`): identify UART/JTAG/SWD pins by measurement,
   capture the boot log with the adapter's TX disconnected, then — gated — the console or bootloader, then debug-port reads.
4. **Storage extraction** (`references/flash-storage.md`): SPI NOR/NAND, I2C EEPROM, eMMC — read twice, hash, never write;
   hand the image to `skill_ref('binary-methodology', 'firmware')`.
5. **Boot and update trust** (`references/boot-update-trust.md`): is the chain verified, can an unsigned or downgraded image run,
   is the update channel authenticated — decided from the boot log, extracted images and the vendor's update artifacts, with
   active tests only on authorized units.
6. **Radio and card interfaces** (`references/rf-rfid-nfc.md`): receive-only SDR capture and analysis, RFID/NFC identification
   and card-security review; anything that transmits is a separate gate.
7. **Restore and return** units in the state received, or record the deviation.

## Using the references

| Area | Reference |
|---|---|
| Teardown authorization, chain of custody, voltage/mains/battery/ESD checklist, radio-law gate, gate map, evidence integrity, stop conditions, restore | `references/authorization-safety.md` |
| Test pads or a header: UART pin/baud identification, listen-only boot-log capture, U-Boot/console review, JTAG/SWD with OpenOCD (read-only), readout protection (STM32 at Level 1) | `references/debug-interfaces.md` |
| SPI flash with flashrom, I2C EEPROM, eMMC (ISP/reader), read-twice-and-hash, secrets triage, hand-off | `references/flash-storage.md` |
| Secure boot, signature verification, rollback/downgrade, update transport and format, debug lock-down, evidence of absence; a U-Boot environment outside the signed image, ESP32 Secure Boot V1 | `references/boot-update-trust.md` |
| A card, radio remote or PowerG panel: SDR receive and decode (rtl_433, HackRF receive, sigrok), LF/HF RFID and NFC (Proxmark3, libnfc), card-family security, emulation/replay gating | `references/rf-rfid-nfc.md` |
| Secure boot, debug lock or protected secrets judged from configuration; an approved glitch, EM or laser test | `references/fault-injection.md` |
| EV charger cable side, vehicle bus, telematics and logging dongles, OBD-II inspection | `references/vehicle-and-charging.md` |

## Gate discipline

Gate kinds are `rules/core.md` §2's. The *authorization document* is the precondition for every row below; a row it does not
list is not permitted, whatever the gate policy would approve.

| Action | Gate kind | One-line why |
|---|---|---|
| Public-source research, datasheets, vendor firmware analysis, operator-supplied photos/captures | none | no contact with the device |
| Listen-only UART capture (adapter TX unconnected); passive SDR receive; logic-analyzer capture of a running device | none | receives only; the operator's wiring is the safety control |
| Reading an extracted image, `sha256sum`, offline analysis | none | artifact work (`rules/core.md` §3 evidence files) |
| Interrupting boot to reach a bootloader prompt; logging into a console with a *provided* credential; read-only commands at a prompt (`printenv`, `md`, `sf read` to RAM, `mmc info`) | `state-change` (volatile) | the unit stops booting normally and is out of service until reset |
| Reading flash/eMMC/EEPROM in-circuit or via clip/reader with the unit's power state as the checklist demands | `state-change` (volatile) if the unit is powered or reset during the read; none for a chip removed from the board | powering/holding in reset alters the unit |
| JTAG/SWD attach, TAP scan, `halt`, memory/flash read via a debug probe | `state-change` (volatile) | a halt stops the processor and the unit is out of service until reset |
| Any write: `setenv`+`saveenv`, `sf write`/`erase`, `mmc write`, `flashrom -w/-E`, `flash write_*`/`erase_*`, option-byte/RDP changes, OTP/fuse programming, `mmc writeprotect … perm` | `destructive` | irreversible or bricking; the unit's own backup must exist and verify first |
| Chip-off, desoldering, decapping, glitch/fault injection, voltage injection | `destructive`; sacrificial units named in the authorization only | physical damage is the method |
| RFID/NFC write to a card you own; tag emulation toward a reader | `state-change` on the card fixture | a reader of a production system is out of scope unless the authorization names it |
| **RF transmit** (replay, emulation, spoofing, active scanning that radiates): `hackrf_transfer -t`/`-c`, Proxmark field/sim commands, SDR TX | `state-change` + `noise`, plus the radio-law gate in `references/authorization-safety.md`; only inside an enclosure or band the authorization names | affects third parties and is regulated |
| Jamming or deliberately interfering with radio services | never — a prohibition, not a gate | unlawful in the U.S. (47 U.S.C. §333) and generally elsewhere; the operator confirms the site's jurisdiction |
| Network contact with the powered device | as the `internal-methodology`/`web-*` gating for the in-scope address | normal scoping |

Scoping in one line: one unit per authorization line (anything else is `out-of-scope`, `rules/core.md` §1); read-only and trace-first; operator measurements are recorded verbatim inputs; extracted images are evidence files, never copied outside `/workspace`. Full rules: `references/authorization-safety.md` (Scoping rules).

## Evidence and cleanup

Per unit: intake record, tool versions, adapter settings, raw captures and dumps with `sha256sum`, and the state the unit was returned in; each fixture recorded before use and removed after. A hand-back is complete when every interface of the authorized units has an outcome (read / locked / not present / not attempted, with the reason) citing its evidence file. Full protocol: `references/authorization-safety.md`.
