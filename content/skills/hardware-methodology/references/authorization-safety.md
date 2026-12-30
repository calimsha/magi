# Teardown Authorization, Safety Gates, Radio Law and Evidence Integrity

Operator-provisioned tools used here: check `command -v sha256sum`, `command -v exiftool`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `hardware-methodology`. The worker produces the plan and
the evidence record; the operator, physically present, performs and signs off the physical steps.

## 1. The teardown authorization (must exist before any physical step)

A written statement in the engagement's ROE (or a document the operator attaches under `/workspace`) that names:

| Item | Content |
|---|---|
| Units | model, serial/asset tag, count; proof the client or operator owns them; each unit's role (primary, spare, **sacrificial**) |
| Location | the lab/site where work happens; mains/RF environment (shielded enclosure available or not) |
| Permitted action classes | choose from: observe/photograph; power-on and passive listen; console/bootloader interaction; debug-port attach; storage read in-circuit; storage read after removal; firmware write/restore; RF receive; RF transmit (with band, power, enclosure); chip-off/destructive; fault injection (its own written approval, sacrificial units) |
| Prohibited | production/customer-installed units, third-party devices in range, firmware flashing of any kind, fault injection without that approval, anything not listed |
| Data handling | what to do with secrets and personal data found on the unit; where images are stored; retention and destruction |
| Vendor/third-party contact | whether findings go to the vendor and who sends them (`disclosure`-style approval; the worker never contacts a vendor) |
| Return | restored-and-returned, quarantined, or destroyed after the engagement |

No authorization, or one that does not name the unit → no physical work: say so in the hand-back and continue only with
public documents and operator-supplied artifacts. A vendor's firmware download analyzed offline needs no device authorization but still follows
the ROE; route it to `skill_ref('binary-methodology', 'firmware')`.

## 2. Intake and chain of custody

On first handling the operator records (the worker writes it into `/workspace/evidence/<unit>-intake.md` from what is returned):

```
unit: <label>   model/rev: <from board silk>   serial: <value>   received: <date/time, from whom>
photos: front, back, label, board both sides, each connector, each chip marking (filenames)
power state at intake: off/charged/battery fitted   seals/tamper evidence: <intact/broken before us>
accessories: <adapters, batteries, SD cards>   condition notes: <damage present at intake>
```
Photographs come before any screw is turned; chip markings are read from them, and datasheets are fetched from public
sources by the operator. Every later action is a dated line in the same file (action, tool, settings, result file).

## 3. Safety gates the operator confirms before anything is connected

The worker lists these in the hand-back and proceeds only on the operator's explicit confirmation:

1. **Unplug first, open second.** Mains-powered devices are opened only when disconnected from the wall; supply sections
   (bulk capacitors, switching supplies) can hold charge after unplugging: no probing of the mains side, and where powered
   testing is needed the operator uses a current-limited bench supply or isolating transformer.
2. **Batteries.** Remove lithium cells before work; never short, puncture, charge unattended, or solder near a fitted cell.
   A swollen, hot or smelling cell stops the work (stop conditions, §7).
3. **ESD.** Wrist strap/mat; handle boards by edges.
4. **Measure before connecting.** The operator reads, with a multimeter or scope, the logic voltage of every line before
   any adapter touches it: GND continuity to the connector shell or a known ground; each signal's idle level. Adapter I/O
   voltage must equal the target's logic level (adapters commonly select 3.3 V or 5 V, and some boards use 1.8 V): a 5 V
   adapter on a 3.3 V or 1.8 V line damages the SoC. Return the readings in the hand-back; the worker records them verbatim with
   instrument and operator.
5. **Wire the minimum.** For UART: GND, and the adapter's RX to the device's TX; adapter TX only after the listen-only phase
   and the gate; **adapter VCC left unconnected** unless the plan says the adapter powers the target. Common ground first, signals
   second.
6. **Pin discovery tools that drive pads** (JTAG pin finders and similar) send voltages on unknown pads: only on units the
   authorization marks sacrificial or after a datasheet/vendor pinout identifies the pins.
7. **Voltage, electromagnetic and laser fault injection** need their own written approval and sacrificial units; without
   it they are not done. What they change in a report and how an approved test is planned: `references/fault-injection.md`.

## 4. Radio-law gate

- **Receive-only is the default.** Listening with an SDR or card reader's passive mode is the baseline; the authorization states
  the frequency ranges of interest.
- **Transmitting is regulated and affects others.** Jurisdictions license or restrict transmit frequency, power and device
  type; in the U.S. unlicensed operation is governed by 47 CFR Part 15,
  and amateur bands need an amateur licence. The authorization names: band, maximum power, the enclosure (a shielded
  enclosure or a properly attenuated cabled/coupled setup where the signal does not radiate), the site's jurisdiction, and who
  holds the licence if one is required. Anything unstated is not permitted. A replay of a captured signal radiates like
  the original and can operate real equipment (garage doors, locks, vehicles, medical or alarm receivers in range).
- **Never jam or deliberately interfere** with radio services (47 U.S.C. §333); this is a prohibition, not a gate.
- **RFID/NFC readers radiate a field** (`hw tune` on a Proxmark3, any reader's poll): keep the antenna away from other
  people's cards, badges and implants; run on a bench with only the unit under test in range.
- **Antenna-port power** (`hackrf_transfer -p`, `rtl_433` `biastee` option) feeds DC to the antenna connector: enable only for
  an active antenna that needs it, never with an unknown or passive antenna/attenuator in line.

## 5. Gate map

The gate map is the table in `hardware-methodology`; the operational rule here: **each state-changing step names its unit, its
tool command, the authorization line that permits it, and its rollback** (for a volatile change: power-cycle; for anything
persistent: a verified backup was made first, §6). A step without a rollback statement is not requested.

## 6. Evidence integrity

```bash
# every dump or capture, at acquisition:
sha256sum /workspace/evidence/<unit>-spi-read1.bin /workspace/evidence/<unit>-spi-read2.bin | tee -a /workspace/evidence/<unit>-hashes.txt
chmod 0444 /workspace/evidence/<unit>-spi-read1.bin                      # the canonical copy is read-only; analysis uses copies
cp /workspace/evidence/<unit>-spi-read1.bin /workspace/recon/<unit>.bin   # work on the copy
```
- **Read twice, compare hashes.** Two reads with different hashes mean an unstable connection or a device that changes
  while read (a running system's volatile region); neither image is evidence until the cause is explained or the read repeated.
- Record tool name and version, adapter and its settings (baud, SPI clock, logic level), cable/clip used, device power state,
  and the time.
- Output files come from the commands that read them (`… > evidence/<file>`; `rules/core.md` §3); an operator-supplied file is
  recorded as operator-supplied.
- Secrets in images or logs are handled per `rules/core.md` §8: referenced by evidence-file path, not pasted into notes.

## 7. Stop conditions (stop the physical work, hand back)

Any of: a measured voltage that is not what the plan assumed; smoke, smell, heat, a swollen battery; the device
resets or behaves unexpectedly when connected; a prompt asking to confirm an erase, unlock or factory reset (do not answer it
— record it); readout protection or lock bits detected (see `debug-interfaces`: the protection is the result, it is not removed);
a second, unlisted device found in the housing or on the bench; two reads that will not match; any question whether the radio
step is permitted. The hand-back states what was observed and the exact decision needed.

## 8. Restore and return

- Remove clips, probes and jumper wires; re-seal the unit; restore it to the powered/unpowered state received.
- The unit is flashed back only from the verified backup, only if the authorization lists firmware writes, and through a
  `destructive` gate with the backup hash in the request.
- Record the returned state (any permanent change — a cut trace, a removed chip, a changed environment variable — is
  listed with the reason). Evidence files are retained or destroyed as the authorization says.

## Scoping rules

- **One unit, one authorization line.** Every command names a unit the authorization lists; a second unit, a neighbouring
  vendor's device or a customer's installed unit is `out-of-scope` (`rules/core.md` §1).
- **Read-only default, trace-first.** If a trace (logic-analyzer capture, passive UART listen, SDR recording) answers the
  question, no probe is driven and nothing is transmitted.
- **Operator measurements are inputs, not worker actions.** Voltage, continuity and field-strength readings come back from
  the operator in the hand-back and are recorded verbatim with who took them and with what instrument.
- **Third-party data on devices.** Extracted images may contain customers' credentials or personal data; treat them as
  evidence files (`rules/core.md` §7/§8), never copied outside `/workspace`.

## Evidence and cleanup

Per unit: intake record, photos referenced by filename (operator-supplied), tool versions, adapter settings (baud, speed, logic
level, probe), raw captures and dumps with `sha256sum` (`references/authorization-safety.md` evidence protocol), and the
state the unit was returned in. Record each fixture (a test card, a flashed unit of your own, a wired harness) before use
and its removal after (`rules/core.md` §2 "Fixtures and clean-up"). A hand-back is complete when every interface of the
authorized units has an outcome (read / locked / not present / not attempted, with the reason) and each such outcome
cites its evidence file.
