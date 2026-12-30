# Fault Injection — What It Changes in a Verdict, and an Approved Test

Scope/ROE: see `hardware-methodology` and `references/authorization-safety.md`. A fault test needs its **own written
approval** and sacrificial units named in it; it is a `destructive` gate. The pod cannot glitch anything: the operator
builds and runs the rig, with its own safety sign-off (lasers, EM probes, opened power stages). The worker's part is the
offline analysis, the request and the evidence record.

## A refused image is not a resisted fault

**Assumption:** secure boot, debug lock or readout protection that refuses every software test holds.

A short disturbance on the supply rail, an electromagnetic pulse or a laser spot corrupts one instruction or comparison
while it runs. Correct code then takes the wrong branch, or copies the wrong length, and the check is passed or
overflowed. Published results with modest equipment:

- **ESP32-C3 and C6:** a voltage glitch on a CPU rail, triggered from the flash clock, turns a constant in a boot ROM
  copy into a larger length and overflows past the ROM's checks; the attacker also controls one or two flash blocks.
- **RP2350, first revision:** laser faults through the back of the die run unsigned firmware without tripping the glitch
  detectors; another fault forces an unverified vector boot, and
  double glitches read OTP secrets directly. A later revision mitigates these: read the revision first.
- **Application SoCs:** an electromagnetic fault turns an `adb` shell into root on a MediaTek-based TV streamer.
- **Post-quantum signatures:** voltage faults make bare-metal Dilithium, XMSS and SPHINCS+ verification accept forgeries.

A newer signature scheme or a glitch detector narrows the attempt; neither ends the question.

## What goes in the report without a fault test (ungated)

**Signal:** the part holds something whose loss matters beyond one unit (a fleet-wide key, a signing or provisioning
secret), or the product's claim is that physical possession gains nothing.

Read the part number and silicon revision from the photographs and check them against published results. Then write "not
tested against fault injection; published results exist for <part>" (or "none found"), and rate by what the protected
secret opens: a per-unit value costs the attacker one unit at a time, a shared one the fleet.

## An approved test

1. **Offline:** find the check (ROM ELF where the vendor publishes it, the bootloader in the disassembler) and state what a
   skipped or corrupted instruction there would give. With no such instruction, there is no test to request.
2. **Trigger** on something observable near it: reset, flash clock activity, a UART byte, the request that enters the
   privileged path.
3. **Sweep** delay, width and level or position; every attempt's parameters and outcome go to evidence.
4. **Controls:** the unfaulted run refuses every time; a success is repeated at the same settings and its hit rate
   recorded; the unit recovers on reset or is written off as the approval allows.

The request: `gate_request(kind="destructive", …)` naming the unit, the method, the rail or surface, the approval line and
what is lost if the part dies.

**Proof:** the unsigned image runs, or the protected value is read, more than once, against a refusing control.

**Not it:** a crash, reset or brown-out; corrupted RAM; a detector tripping; a single success nobody can repeat.
