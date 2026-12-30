# RF, SDR, RFID and NFC Interfaces

Operator-provisioned tools used here: check `command -v rtl_test`, `command -v rtl_433`, `command -v rtl_sdr`, `command -v hackrf_info`, `command -v hackrf_transfer`, `command -v pm3`, `command -v nfc-list`, `command -v sigrok-cli`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `hardware-methodology` and `references/authorization-safety.md` (the radio-law gate lives there). Default is
**receive-only on a bench with only the unit under test in range**. Anything that radiates — replay, emulation, simulation,
active scanning — is a gated, authorization-listed step inside the enclosure or band the authorization names. Jamming is a
prohibition, not a gate. BLE and Wi-Fi are `skill_load('wireless-methodology')`; this reference is for sub-GHz/ISM links,
other proprietary radios, and RFID/NFC credentials.

## Prerequisites

- Authorization lists "RF receive" (and, separately, "RF transmit" with band/power/enclosure if any transmit step is planned) and
  names the credential cards/tags that are fixtures you may read, write or emulate.
- Hardware attached to the pod by the operator and visible: `rtl_test -t` (RTL-SDR), `hackrf_info` (HackRF), `pm3 --help`/`hw version`
  (Proxmark3 client), `nfc-list` (a libnfc-supported reader). Missing → hand-back with the exact device.
- Public frequency/modulation intelligence first: the device's regulatory ID (label) leads to its public filing, which lists
  operating frequencies and modulation. The operator brings it; it narrows the capture so no wider spectrum is recorded.

## SDR: receive, record, decode

```bash
rtl_test -t                                                       # tuner sanity check
rtl_433 -f 433.92M -s 250k -F json:/workspace/evidence/<unit>-rtl433.json     # decode known ISM protocols, receive-only
rtl_433 -f 433.92M -s 250k -w /workspace/evidence/<unit>-433.cu8              # save the raw IQ stream
rtl_433 -r /workspace/evidence/<unit>-433.cu8 -A                              # offline pulse analyzer (add -R 0 to silence decoders)
hackrf_transfer -r /workspace/evidence/<unit>-433.iq -f 433920000 -s 2000000 -n 20000000   # HackRF receive, 10 s at 2 Msps
```
- **Output sinks are scope.** rtl_433 can send decoded data to `mqtt`, `syslog`, `influx`, `http` outputs: use file outputs only; a
  network sink is a connection to a host the scope check must allow.
- **Antenna power.** Leave `hackrf_transfer -p 1` and rtl_433's `biastee` off unless the antenna is documented as active.
- **Decoders:** use rtl_433's built-in decoders, its flex decoder (`-X 'n=name,m=OOK_PWM,s=…,l=…,r=…'`; `rtl_433 -X help`) or
  the operator's GUI tools (inspectrum, Universal Radio Hacker) for waveform work. Writing a demodulator from scratch is not an
  option (`rules/core.md` §5); if none fits, hand back the capture with what you measured.

**What the analysis must answer** (per captured link):

| Question | Evidence | Finding when |
|---|---|---|
| Is anything encrypted/authenticated? | decoded fields; entropy of the payload | readable device IDs, sensor values or commands |
| Fixed code or rolling code? | capture the *same* button/command several times; compare frames | frames identical across presses (static code, replayable); changing frames with no visible counter need cryptographic analysis, not a verdict |
| Integrity | checksum/CRC only vs MAC | a CRC with no authentication means anyone can forge valid frames |
| Pairing/learn mode | what the receiver accepts while in learn mode | learn mode open without physical action |
| Command semantics | correlate capture with the device's observed action (operator notes) | safety-relevant action (lock, alarm disarm) on a replayable frame |

"Replayable" is established by *analysis of two captures first*. Demonstrating it needs a transmit step: only with the authorization's
transmit line, inside the named enclosure, at minimum power, against the unit under test; for HackRF `hackrf_transfer -t <file>`
with `-x <TX VGA gain>` starting at the lowest setting and the amplifier off (`-a 0`). That step is its own gate request
naming the file, the frequency, the gain, the enclosure and the rollback (stop transmission; reset the unit). The negative
control is a second capture and replay after the unit's pairing is cycled: a rolling-code receiver rejects the stale frame.

Other proprietary radios (Zigbee, Z-Wave, LoRa, sub-GHz vendor protocols): identify frequency and modulation from the public filing, record
passively, and look for published decoding research on that radio before concluding nothing reads it; ask for its tool by
name. With none, hand the IQ capture back as the result.
A link that bridges into process control → `skill_ref('ot-ics-methodology', 'safety-and-scoping')` before any transmission.

### Frequency-hopping alarm radios (PowerG)

**Assumption:** a proprietary, hopping, two-way sensor radio cannot be read, so its security cannot be assessed. The
protocol is reverse engineered, with a major weakness in common deployments, and open tooling captures it with a HackRF,
decodes packets and analyses pairing.

**Signal:** an alarm or building panel whose wireless sensors are PowerG (868/915 MHz class, 50 channels).

**Test:** ask for that tooling; receive only, on an owned or authorized panel and sensor: capture a pairing and routine
traffic, and read which fields are protected and with what key. Any replay is the transmit gate above.

**Proof:** decoded sensor events, or a replay the owned panel accepts.

**Not it:** frames that decode to ciphertext under a per-pairing key; another vendor's 433 MHz sensor in the same building.

## RFID and NFC credentials

| Family | Typical cards | Security model | Review |
|---|---|---|---|
| LF 125/134 kHz | EM4100/EM410x, HID Prox, T55xx | identifier only; no authentication | a reader that accepts the UID alone is a design finding; clones are trivial |
| HF 13.56 MHz, ISO 14443A | MIFARE Classic (Crypto1), Ultralight, DESFire EV1/2/3, MIFARE Plus | varies from none to AES mutual authentication | identify the exact family and configuration first |
| HF ISO 15693 and others | vicinity tags, iCLASS, FeliCa | varies | identify, then follow the family's own documentation |
| UHF 860–960 MHz | EPC Gen2 | tag IDs; optional access/kill passwords | inventory and password configuration only |

```bash
pm3 -c 'hw version'            # client/firmware versions (record them)
pm3 -c 'hf search'             # identify an HF tag (the fixture card on the antenna)
pm3 -c 'lf search'             # identify an LF tag
pm3 -c 'hf 14a info'           # ISO 14443-A detail: ATQA/SAK/UID and card-family hints
nfc-list                       # libnfc: readers and targets in the field
```
`hw tune` *energizes the antenna*: bench rules from `authorization-safety` apply. One `pm3 -c` command per line, teed to
evidence.

Per-family review:

1. **Identify** the card's family and, for MIFARE, the exact variant before choosing any tool. A wrong guess wastes attempts and can
   lock some cards after repeated failures.
2. **UID-only systems.** Present the *fixture* card's UID to the reader under test (read from the card with `hf 14a info`); that a
   reader grants access on UID alone is the finding. Emulating or presenting a UID from a magic card is an RFID transmission toward a
   reader: gated and limited to the reader the authorization names.
3. **MIFARE Classic.** Crypto1 is broken. On a fixture card, key
   recovery is `hf mf autopwn` (options include `--1k`, `-f <dictionary>`, `-k <known key>`), followed by `hf mf dump`.
   Key recovery is brute-force-class work, so treat it like the `crack` gate of `rules/core.md` §2: the operator decides,
   with the card fixture and exact command named and
   `tried` stating the identification and default-key observations already made (if the harness does not accept that form for a
   card, ask with `gate_request(kind="operator", …)`). Recovered keys are evidence-file credentials. Writing a block
   (`hf mf wrbl`) to a card is a `state-change` on that fixture card.

   **Compatible chips with a factory key (FM11RF08S and relatives).** Assumption: a card that resists the known card-only
   attacks holds its keys. These compatible parts add a static encrypted nonce against those attacks and also carry a
   hardware backdoor key that, with a few minutes of card access, compromises every user key; another such key is common
   to older cards of several manufacturers. Signal: `autopwn`, `nested` or `hardnested` stops with "Static encrypted
   nonce detected". `hf mf info` on a current client reads the card, names the chip and prints the backdoor key it
   answers to. Test: on the fixture card, `hf mf autopwn` of a current client, which carries the recovery for this
   variant where older ones abort (key recovery: the same ask as above). Proof: the recovered sector keys open the dump.
   Per-card key diversification does not help on such a chip.

4. **DESFire, Plus, Seos and other AES-based families.** No claim of weakness without configuration evidence: read card info
   (`hf mfdes info`, `hf mfp info`), then check default or all-zero master keys, unauthenticated file access rights, a
   single key shared by every card of the deployment (compare two authorized cards), and whether the reader enforces authentication
   rather than reading the UID. Whether keys are *diversified* per card is the main differentiator.
5. **NFC tags (NDEF).** Read with `nfc-poll`/`nfc-list` or the operator's phone; check for sensitive content, URLs/URIs the device
   or app trusts, and whether tags are write-locked. Writing to a tag the system will later read (to test URI handling) is a
   `state-change` on a fixture tag only.
6. **Reader-to-controller wiring** (Wiegand and similar) carries the credential on the cable between reader and controller; access
   to that cable is a physical-security finding the operator confirms on site, not a radio test.

## Negative controls and false positives

- A reader that rejects a UID-matching clone because it checks authenticated data or a diversified key is the passing control: record
  the rejection transcript.
- A decoded frame that is a plain sensor reading with no actuation is a privacy note, not a command-injection finding.
- Antenna/tuning readings, or `hf search` failing to find a tag, say nothing about the card's security: position and tuning first.
- Two identical frames from a device that sends periodic beacons are not proof of a replayable *command*: tie the frame to an action.

## Evidence and completion

Evidence: filing reference, receiver settings (frequency, sample rate, gain), raw captures with hashes, decoded output, repeated-press
comparison, card identification transcripts, key-recovery output as evidence files, and any transmit gate decision. Complete when every
radio link and every credential family of the authorized units has an outcome (identified + analysed / not present / not attempted,
with the reason) and every transmit step either has its gate decision and controls or is listed as not performed.
