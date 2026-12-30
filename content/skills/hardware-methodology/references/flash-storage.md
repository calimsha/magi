# Storage Extraction — SPI Flash, I2C EEPROM, eMMC

Operator-provisioned tools used here: check `command -v flashrom`, `command -v i2cdetect`, `command -v i2cdump`, `command -v i2ctransfer`, `command -v mmc`, `command -v sigrok-cli`, `command -v blockdev`, `command -v ddrescue`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `hardware-methodology` and `references/authorization-safety.md`. Everything here is **read-only**: the commands that
write (`flashrom -w`/`-E`, `i2cset`, `mmc write…`, `dd of=/dev/…`) are `destructive` gate items and none of them appears below
as a step. The operator does the wiring; the pod runs the reader and the analysis.

## Prerequisites

- Authorization lists the action class (in-circuit read, or read after removal) for the unit; intake and photographs done.
- Chip identified from its marking and its datasheet obtained: **capacity, supply voltage (3.3 V vs 1.8 V parts exist), package
  and protocol** (SPI NOR, SPI NAND, parallel NAND, I2C/Microwire EEPROM, eMMC). The tool and wiring follow from it.
- The adapter appears in the pod (`lsusb`, `ls /dev/spidev* /dev/i2c-* /dev/ttyUSB* /dev/sd?`).
- Power discipline decided with the operator in advance: **unit unpowered and battery removed** for a clip read, so the
  programmer powers only the flash; if other components on the board back-power through the data lines and the read is unstable,
  the answer is holding the SoC in reset or removing the chip (the latter a `destructive`-class step), never forcing the read.
- Programmer I/O level equals the chip's supply: 1.8 V parts need a level shifter or 1.8 V-capable adapter. Inexpensive CH341A
  boards often drive 5 V signals regardless of their jumper (verify): the operator
  measures the programmer's output with a multimeter before the clip goes on.

## SPI NOR flash (`flashrom`)

```bash
flashrom -p ch341a_spi                                    # probe only: prints the detected chip(s), reads nothing
flashrom -p ch341a_spi --flash-name                       # name of the detected chip
flashrom -p ch341a_spi -c "<CHIP>" -r /workspace/evidence/<unit>-spi-read1.bin 2>&1 | tee /workspace/evidence/<unit>-flashrom-read1.log
flashrom -p ch341a_spi -c "<CHIP>" -r /workspace/evidence/<unit>-spi-read2.bin 2>&1 | tee /workspace/evidence/<unit>-flashrom-read2.log
sha256sum /workspace/evidence/<unit>-spi-read1.bin /workspace/evidence/<unit>-spi-read2.bin     # must match
```

Programmer strings: `ch341a_spi`;
`ft2232_spi:type=<model>,port=<interface>` (FT2232/4232H/232H family); `linux_spi:dev=/dev/spidevX.Y[,spispeed=<kHz>]` (an SBC's SPI
controller); `serprog:dev=/dev/<tty>:<baud>[,spispeed=<freq>]` (serprog devices); `buspirate_spi:dev=/dev/<tty>,spispeed=<freq>`.
`-p` is mandatory for every operation that touches the chip; `-c <chip>` selects the definition when several match
(`flashrom -L` lists them). `-r` reads, `-v` verifies against a file; `-w` and `-E` write and erase and are not used here.
`--read-repeated [=<count>]` (majority-voted reads): check `flashrom --help`; without it do the
two reads and hash compare above.

Results:

- Two identical hashes → canonical image; record size against the datasheet capacity (a short file means a wrong chip definition).
- Differing hashes → unstable wiring/clip, back-powering, or too-fast clock: lower the programmer's SPI speed, reseat the clip, hold
  the SoC in reset, repeat. Neither image is evidence until two reads agree.
- Probe returns no chip or `0xFF`/`0x00` IDs → wiring, voltage or a device that holds the bus; a stop condition if the board
  powers up or heats.
- Hand the image to `skill_ref('binary-methodology', 'firmware')` for unpacking (`binwalk`/`unblob`, squashfs/UBI/JFFS2, credential
  hunting, emulation). Hardware-specific triage below comes first.

## I2C EEPROM and I2C buses

Passive first: decode what the device itself says on the bus.

```bash
sigrok-cli --driver fx2lafw --channels D0=SCL,D1=SDA --config samplerate=2m --time 20s -o /workspace/evidence/<unit>-i2c.sr
sigrok-cli -i /workspace/evidence/<unit>-i2c.sr -P i2c:scl=SCL:sda=SDA -A i2c
```
(`--channels <n>=<name>`, `-P <decoder>:<channel>=<name>`; operator wires the analyzer high-impedance to SCL/SDA/GND
while the unit boots.) Addresses seen on the trace are the device inventory; EEPROMs usually sit at `0x50`–`0x57`.

Active reads, from a Linux I2C master the operator attached (the pod's `/dev/i2c-N`, or a USB adapter that exposes one):

```bash
i2cdetect -l                                       # list buses
i2cdetect -y -r <bus> 0x50 0x57                    # probe only the EEPROM address range, read-byte probing
i2cdump -y -r 0x00-0xff <bus> 0x50 b | tee /workspace/evidence/<unit>-eeprom-0x50.txt   # byte-mode dump (small EEPROMs)
i2ctransfer -y <bus> w2@0x50 0x00 0x00 r16         # 16-bit-address EEPROMs: write the address, read 16 bytes
```
`i2cdetect` "can confuse your I2C bus, cause data loss and worse" (`i2cdetect(8)`), and `i2cdump` asks for confirmation
unless `-y`: scan only the narrow range a datasheet implies, never the default full-range scan on a live board, never the
quick-write probe (`-q`). The first `w2@…` in `i2ctransfer` is the
read-address write, not a data write; the operator confirms the part's address width from its datasheet first. Do not run
`i2cset`, `eeprog -w` or anything that writes; do not toggle the EEPROM's write-protect pin.

What EEPROMs hold: serial numbers and MAC addresses, calibration, region/feature flags, occasionally keys, license tokens or
credentials. Record anything credential-like as an evidence-file secret.

## eMMC

Three routes, in order of preference:

1. **Through the device's own OS** (a root shell already obtained under an authorized console/debug step, `debug-interfaces`):
   `mmc extcsd read /dev/mmcblk0` (mmc-utils; reports the extended CSD including boot and write-protect configuration) and
   `mmc writeprotect user get /dev/mmcblk0`. Streaming the device to the pod needs the unit on the network and is a connection from the
   unit to an in-scope pod listener: allocate it per `rules/core.md` §4 and treat the transfer as `state-change`.
2. **In-system reading (ISP):** the operator solders thin wires to the eMMC's CLK, CMD, DAT0 (optionally more data lines),
   VCC/VCCQ and GND and connects them to an eMMC-capable reader, with the SoC held in reset or unpowered so it does not contend
   for the bus. The authorization must list "storage read in-circuit".
3. **Chip-off:** removal and BGA reading — `destructive` class, sacrificial unit only.

When the reader presents the card to the pod (`/dev/sdX` or `/dev/mmcblkN`):

```bash
lsblk -o NAME,SIZE,MODEL,RO /dev/sdX                    # identify; confirm the size matches the datasheet
blockdev --setro /dev/sdX && blockdev --getro /dev/sdX  # must print 1 before anything else touches it
dd if=/dev/sdX of=/workspace/evidence/<unit>-emmc.img bs=1M status=progress 2>&1 | tee /workspace/evidence/<unit>-emmc-dd.log
sha256sum /workspace/evidence/<unit>-emmc.img; blockdev --getsize64 /dev/sdX
# the same again to -emmc2.img; hashes must match
ddrescue -n /dev/sdX /workspace/evidence/<unit>-emmc-rescue.img /workspace/evidence/<unit>-emmc.map   # only if dd stops on read errors
```
`dd` without `conv=noerror,sync` stops at the first read error, which keeps a failing read visible (the `sync` padding would hide
it). Boot partitions (`/dev/mmcblkNboot0`, `boot1`) and the RPMB are separate regions: read the boot partitions as their own
images; Linux exposes them read-only by default. Never run `mmc writeprotect … set`, `mmc bootpart enable`, or any `mmc`
subcommand that sets configuration: some settings (`perm` write-protect, one-time-programmable fields) cannot be reverted.

Inspect the image read-only: `fdisk -l <img>`, `sfdisk -d <img>`, `losetup --find --show --read-only --partscan <img>`,
`debugfs -R 'ls -l /' <partition>` (`command -v debugfs`, else `tool_request` id `forensics-tools`). If the pod's container privileges forbid loop mounts, carve partitions with `dd` at offsets from
the partition table and give them to `unblob` (`skill_ref('binary-methodology', 'firmware')`).

## Triage that is specific to a physical dump

| Look for | Method | Why |
|---|---|---|
| Layout: bootloader, environment, kernel, rootfs, data, factory/calibration partitions | `binwalk <img>`; offsets from `mtdparts=` in the boot log; partition tables | map for every later step |
| Bootloader environment | `strings -n 8 <img> \| grep -E 'bootcmd|bootargs|ipaddr|serverip'` near the env offset | boot flow, debug flags, hard-coded servers |
| Encrypted/compressed regions | `binwalk -E <img>` (entropy plot): near-uniform high entropy with no signatures | encryption present (a control) vs compressed data to unpack |
| Per-unit vs fleet-wide secrets | with two authorized units: `cmp -l unitA.bin unitB.bin \| wc -l`, then inspect the differing offsets | secrets identical across units (shared keys, a common root password hash, one TLS key) are a fleet-wide finding; per-unit values are the baseline |
| Credentials, keys, certificates, update URLs | the pass in `skill_ref('binary-methodology', 'firmware')` | feeds the device's remote surface |
| Wear/erase state, factory-reset residue | compare data partition before/after a *documented* factory reset (only on a unit the authorization lets you reset) | whether reset really erases user data |

## Negative controls and false positives

- A flash that is fully encrypted (no signatures, flat entropy) with a key not on the board is a *passing* confidentiality
  control for the firmware image; it does not say anything about the running device.
- A blank (`0xFF`) read of a chip whose probe worked can mean a protected/locked region: record it as protected, not empty.
- A dump whose rootfs is read-only squashfs with root-owned files and no credentials is a clean result: say so.
- Shared strings across units that are public (vendor CA certificates) are not shared *secrets*; test whether a private key is
  present.

## Evidence and completion

Evidence: chip photo/marking, datasheet reference, programmer and settings, both reads and their hashes, logs, the I2C trace, mmc-utils
output, partition-table listings. Complete when each storage device on the board is listed with its outcome (imaged and hash-verified
twice / locked / not accessible, with the reason) and every image is handed to the firmware analysis or recorded as encrypted.
