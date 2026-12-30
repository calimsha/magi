# Evidence Intake — Hash, Read-Only, Time Provenance

Prerequisite: the artifact is already in the pod at the path the operator or client gave. Standards: RFC 3227 (order of volatility, clock notes); NIST SP 800-86.

## 1. Fingerprint before anything reads it

```bash
mkdir -p evidence/intake
f=/path/as/received/disk.E01
stat -c '%n  %s bytes  mtime=%y' "$f" | tee evidence/intake/disk.stat
sha256sum "$f" | tee evidence/intake/disk.sha256
```

Close the case with `sha256sum -c evidence/intake/disk.sha256` printing `OK`: that line is the proof nothing wrote to the input. A tool that wants to write beside its input (index files, caches) gets a copy in `work/` that is hashed on creation; the original is never opened for write.

## 2. Container formats

`ewfinfo`, `ewfverify`, `ewfmount`, `qemu-img`: `command -v`, else `tool_request` id `forensics-tools`.

| Format | Verify and open read-only | Trap |
|---|---|---|
| raw / dd | `sha256sum`; Sleuth Kit reads it directly | Partition offsets are in sectors: `mmls` first |
| E01 / Ex01 | `ewfinfo f.E01`, `ewfverify f.E01` (checks the media hash stored inside the container), `ewfmount f.E01 /mnt/ewf` exposes `ewf1` as raw | Two hashes exist: the container file's and the media's. Record both and say which is which |
| VMDK / VHD(X) / QCOW2 | `qemu-img info f` (shows backing chain), `qemu-img convert -O raw f work/f.raw` (reads the source only) | A snapshot chain needs every parent: hash each file in it |
| Memory (`.raw` `.mem` `.vmem` `.dmp` `.lime`) | `file`, size roughly equals RAM, then `references/memory-triage.md` identification | VMware needs `.vmem` with its `.vmss`/`.vmsn`; a crash dump is not a full dump |
| pcap / pcapng | `capinfos f.pcapng` (first/last packet time, link type, packets, drops) | Capture point and snaplen decide what is missing |
| EVTX | `chainsaw analyse evtx <dir>` (per-channel counts, record-id range) | A copy taken from a live host may be flagged dirty; parse still works, note it |

Mounting is optional and needs privilege the pod may lack. Prefer tools that read the image without mounting (Sleuth Kit, `ewfmount`, Plaso). When a mount is required: `losetup -r -f --show image.raw`, then `mount -o ro,noload,noexec,nodev /dev/loopXpN /mnt/x` (ext4: `noload` stops journal replay; XFS: `norecovery`; NTFS: `-t ntfs3 -o ro` or `ntfs-3g -o ro`). Without the privilege, hand back naming it.

## 3. Time provenance

Fix the zone and clock of every source before building a timeline.

| Source | Time semantics | Trap |
|---|---|---|
| EVTX `TimeCreated/@SystemTime`, Sysmon `UtcTime`, Volatility output | UTC | Event Viewer displays local time; export tools default differently: pass the UTC flag explicitly (Chainsaw `--timezone UTC`) |
| NTFS `$STANDARD_INFORMATION` / `$FILE_NAME`, registry FILETIME, Prefetch | UTC (100 ns ticks since 1601) | `$SI` can be set by user-mode code (timestomp); `$FN` only by the kernel: compare both |
| FAT (USB sticks, EFI partitions) | Local time of the writing machine, 2 s resolution, no zone stored | Cannot be placed on a UTC axis without the machine's zone |
| ext4 | UTC epoch; `crtime` (birth) exists only on ext4 inodes | `ctime` is change time, not creation |
| Traditional syslog text (`auth.log`, `secure`, `messages`) | Host-local, no year, no zone | The year comes from the file's rotation context; journald files carry real timestamps (`journalctl --file F --utc`) |
| pcap / pcapng | Capture host's clock, epoch seconds | Skew against the endpoints is unmeasured until you anchor it |
| Chrome/Edge history | Microseconds since 1601-01-01 UTC; Firefox microseconds since 1970 | Convert explicitly, never eyeball |
| Office/ZIP/LNK DOS times | Local, 2 s | |

**Clock offset.** If the acquirer printed `date -u` next to a trusted reference, record the delta. If not, anchor on an event visible in two sources with independent clocks (a logon in the DC's Security log and the same TCP session start in a capture), compute the offset, and label it `[INFERENCE]`.

## 4. Provenance record

One file per input, written by commands:

```bash
{ echo "# source: <who handed it over, via what channel>  received: $(date -u +%FT%TZ)"
  echo "# acquired by: <tool+version, on which host, at what UTC>  clock offset: <+/-Ns vs reference | unknown>"
  sha256sum "$f"; ewfverify "$f" 2>&1 | tail -3; } | tee evidence/intake/disk.custody
```

Later steps append tool versions (`vol --version`, `chainsaw --version`, `tshark --version | head -1`) to the same directory.

## 5. Live acquisition — a runbook for the owner, not a worker step

Hand this to the client's IR team when the evidence does not exist yet. Order of volatility (RFC 3227): memory, then network state and process list, then disk, then logs and remote/archival data. Memory: WinPmem or FTK Imager on Windows, AVML on Linux. Disk: a write-blocker or a snapshot, then `ewfacquire`/`dc3dd` with a hash computed during the read and verified after. Print `date -u` beside a reference clock in the acquisition notes. Collect to separate media, hash on the media, and log every hand-over.

## Cleanup

Copies and conversions under `work/` are yours: remove them by exact name once the report is accepted. Inputs and everything under `evidence/` stay as recorded; nothing in this skill deletes by pattern.

## Completion

Every input has stat + sha256 + custody file in `evidence/intake/`, container hashes are labelled, every source's zone is written, and `sha256sum -c` is queued as the last command of the case.
