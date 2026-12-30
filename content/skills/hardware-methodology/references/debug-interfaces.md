# Debug Interfaces — UART, Bootloader Console, JTAG/SWD

Operator-provisioned tools used here: check `command -v picocom`, `command -v stty`, `command -v sigrok-cli`, `command -v openocd`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `hardware-methodology` and `references/authorization-safety.md` (authorization, voltage checklist, stop
conditions). Hardware steps are the operator's; the worker issues them as hand-back asks and runs only the software side
(capture, decode, console). The adapter must appear in the pod first (`ls /dev/serial/by-id`, `lsusb`); no adapter = hand back.

## 1. Locate candidates (operator, from photographs and the board)

- UART pad rows near the SoC; JTAG/SWD headers or test pads. A pinout comes from the SoC/MCU datasheet or the vendor's
  board documentation: find it before connecting anything (pin-finders that drive pads are gated in
  `authorization-safety`).
- Identify the SoC and flash from chip markings in the photographs; the part number drives every later choice (target config,
  readout-protection scheme, flash command set).

## 2. Identify the UART by measurement (operator, with the safety checklist done)

Return these readings, per candidate pad, with the instrument named:

| Reading | Meaning |
|---|---|
| Continuity to a known ground (connector shell, USB shield) | the GND pad |
| Steady voltage against GND with the board powered | VCC; record the value (1.8 / 3.3 / 5 V). Not connected to the adapter |
| Idle level and activity at power-on | the device's **TX**: idles at logic high, then flickers during boot |
| Idle logic-high but no boot activity | likely the device's **RX** |

**Baud rate from a trace** (listen-only; needs a logic analyzer the operator attached and a sigrok-supported driver):

```bash
sigrok-cli --scan                                                   # lists detected devices
sigrok-cli --driver fx2lafw --channels D0 --config samplerate=4m --time 10s -o /workspace/evidence/<unit>-uart-trace.sr
# power-cycle the unit (operator) while the capture runs; then decode with candidate rates:
sigrok-cli -i /workspace/evidence/<unit>-uart-trace.sr -P uart:rx=D0:baudrate=115200 -A uart
```
The shortest pulse is one bit: baud ≈ 1 / pulse width. Confirm by decoding: readable ASCII at the candidate rate, no
framing errors; the trace decides, not the habit.

## 3. Listen-only boot log (ungated)

Wiring: adapter **RX** ← device TX, adapter GND ↔ device GND, adapter TX *unconnected*. With no path to the device's RX
nothing can be typed or changed.

```bash
stty -F /dev/ttyUSB0 115200 cs8 -cstopb -parenb raw -echo -hupcl
timeout 120 cat /dev/ttyUSB0 | tee /workspace/evidence/<unit>-uart-boot.log
# the operator power-cycles the unit once the command is running
```
(`-hupcl` stops the port driver from dropping modem-control lines on close, which on some boards resets the target;
picocom's `--noreset`/`-r` does the same interactively.)

Read the log for evidence, each recorded with its line:

| Look for | Why it matters |
|---|---|
| Bootloader banner and version (U-Boot `U-Boot 20xx.xx`), SoC, DRAM, flash chip | exact versions map to advisories (`skill_ref('cve-research', 'sources')`) |
| `Hit any key to stop autoboot: N` and its delay | the bootloader can be interrupted: console access is a gated step below |
| Kernel command line: `console=ttyS0,115200`, `root=`, `init=`, `mtdparts=`/`ubi.mtd=` | the flash layout (feeds `flash-storage`), whether a root shell is the init |
| Secure-boot lines (`verified`, `signature`, `FIT`, `Authenticated`, `secure boot disabled`) | input to `boot-update-trust` |
| Credentials, tokens, Wi-Fi keys, update URLs printed at boot | evidence-file secrets (`rules/core.md` §8) |
| A shell or login prompt at the end | unauthenticated root console = finding by itself: record the prompt, do not type |

Result states: *console absent/silent*, *log only*, *login prompt*, *unauthenticated shell*, *bootloader prompt*.
A silent line that shows noise only is a wrong baud or a wrong pad; try the traced rate before concluding "no UART".

## 4. Interactive console and bootloader (`state-change`, volatile; authorization must list it)

Connect adapter TX only now, after the gate. Use the interactive session facility the harness gives you for a pty
(`rules/core.md` §4) around `picocom -b 115200 --noreset /dev/ttyUSB0`; exit with `C-a C-x`. Capture the session transcript to an
evidence file.

- **Login prompt:** only a *provided* credential. Guessing defaults is a `noise` item and is limited by the ROE; a documented vendor
  default from public sources goes to the operator as a question before it is tried.
- **U-Boot read-only commands**: `version`, `help`,
  `printenv`, `bdinfo`, `md.b <addr> <len>` (memory dump), `sf probe` then `sf read <ram-addr> <offset> <len>` (SPI flash
  to RAM), `mmc info`, `mmc part`. `printenv` often shows `bootcmd`, `bootargs`, server IPs and credentials; save it whole.
  A serial link at 115200 baud moves roughly 11 kB/s: use it for small reads (environment, a header, one partition table), and
  extract images through `flash-storage` instead.
- **Gated as `destructive` (persist or erase):** `setenv` followed by `saveenv`, `sf erase`/`sf write`, `nand erase`/`write`,
  `mmc write`. **Gated as `state-change`, listed in the authorization:** image loading (`tftpboot`, `loady`, which puts
  chosen code in RAM and, for TFTP, contacts a server) and running what was loaded.
- **A one-time `setenv bootargs … init=/bin/sh` + `boot`** changes what the unit executes for that boot (nothing persists
  without `saveenv`). It requires its own `state-change` request that names the unit, the
  exact `bootargs`, and the rollback (power-cycle), and happens only if the authorization lists "boot with modified arguments".
- Finding statements: "bootloader interruptible without authentication", "environment writable", "unauthenticated root shell on
  UART" — each with the transcript and the negative control from `boot-update-trust` where applicable (a unit whose bootloader
  ignores input or requires a password is the passing control).

## 5. JTAG/SWD (`state-change`, volatile; authorization must list "debug-port attach")

Use the OpenOCD session in the pod; the services it opens (telnet 4444, GDB) listen on loopback by default (`bindto`):
leave it that way, and bind only a port the assignment allocates when the engagement
names one (`rules/core.md` §4).

1. **Choose the configs from the identified parts**, not by guessing: an interface config for the probe
   (`interface/ftdi/<adapter>.cfg`, `interface/cmsis-dap.cfg`, …) and a target config for the MCU/SoC
   (`target/<family>.cfg`). *Read the target config first*: some configs script resets or halts on `init`; one that does is
   not read-only and goes through the gate as such.
2. **Enumerate the scan chain, then stop** (no halt, no flash access):

   ```bash
   openocd -f interface/<probe>.cfg -f target/<mcu>.cfg \
           -c "transport select swd" -c "adapter speed 1000" \
           -c "init" -c "scan_chain" -c "shutdown" 2>&1 | tee /workspace/evidence/<unit>-openocd-scan.txt
   ```
   (Older OpenOCD releases spell the speed command `adapter_khz`.) A line like
   `JTAG tap: <name>.cpu tap/device found: 0x…` (ID code, manufacturer, part, version) is the proof the port answers;
   "no taps found"/"Error connecting DP" with wiring confirmed is a *locked or absent* result. The ID code is recorded and
   matched against the datasheet.
3. **If, and only if, the authorization lists reads:** the session commands (telnet to the loopback port, or more `-c`) are
   `targets`, `halt` (stops the CPU: gated), `mdw <addr> [count]` (memory words), `dump_image <file> <addr> <size>` (target
   memory to file), `flash banks`, `flash probe <bank>`, `flash read_bank <bank> <file> [offset [length]]` (flash to file). Each is a read; each
   goes to `evidence/` and is hashed twice.
4. **Never:** `flash write_*`, `flash erase_*`, `flash protect … off`, vendor `unlock`/`option_write` commands, `reset` in a mode
   that changes boot configuration.

**Readout protection is a result.** MCU families lock debug/flash readout with protection levels; e.g.
STM32 Level 1 blocks flash readout through the debugger (what else it covers, SRAM included, differs by family),
*reprogramming Level 1 to Level 0 mass-erases the flash*, and Level 2 is irreversible unless the part takes an OEM key
set beforehand (STM32U0, U5, C5; other families differ: read the part's own reference manual). Record a protected part as "debug locked (protection level <n> per <register/observation>)":
the control is in place, which does not show that the content stays secret. The protection is never lifted (that destroys the
firmware under test); §6 and `references/fault-injection.md` say what gets past it with the protection still on.

## 6. Protected flash read back through the running firmware

**Assumption:** readout protection that still allows a debugger to attach keeps the flash content inside the chip.

**Signal:** STM32G0, C0 or F0 at Level 1 (not 2), or F1 with its single read protection on, whose firmware computes a
CRC over its own flash at boot.

**Where:** the boot log, a sibling build from a vendor update (look for the CRC routine), the SWD pads.

**Test:** STM32-TraceRip records the device's execution while protection stays on and rebuilds flash from the values seen
during that boot check. Offline first: part, revision, level, and whether the check covers the whole image. Running it is
a debug attach on a sacrificial unit the authorization lists (`state-change`; `destructive` if the board has to be
modified to reach pins); read what the tool does to the part before asking, and refuse a mode that writes option bytes.
The tool is not part of this harness: ask for it by name (`rules/core.md` §5).

**Proof:** the rebuilt image matches a known build's hash, or its vector table and strings read coherently, and the part
still reports the same protection.

**Not it:** `0xFF` or bus-fault reads (that is the lock working); Level 2; no boot-time check; a partial image with nothing
to verify it against.

**Siblings:** other MCUs whose firmware checks itself at boot; the same traces as coverage for black-box fuzzing.

## Negative controls and false positives

- A UART that prints logs but ignores input (RX not connected on the board, or console disabled at runtime) is "log-only": record
  what the log leaks, not "shell access".
- A JTAG TAP answering with an ID code but with the core's debug access disabled by the vendor is "port present, access locked".
- Boot-log secrets are findings only if they are the device's live credentials; sample/default strings that the firmware analysis
  shows unused are leads.
- Differences between units (a pre-production board with debug enabled vs retail) change the claim: record the unit's revision.

## Evidence and completion

Evidence: photographs/pad map, the operator's measurements, trace and decode, boot log, console transcript, OpenOCD scan output,
hashes. Complete when UART and JTAG/SWD each have a recorded state (absent / present-locked / log-only / console / bootloader /
debug-open) with the evidence file for it, every command issued at a prompt is listed with its gate, and the unit is back in its intake state.
