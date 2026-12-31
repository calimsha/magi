# Disk Images — Sleuth Kit, MFT Checks, Super-Timeline

Disk shows what *persisted*: files, deleted entries, execution traces, user activity. Prerequisite: the image is hashed and its container understood (`references/evidence-intake.md`); `command -v mmls fls icat istat mactime plaso-log2timeline plaso-psort debugfs mke2fs` before planning around a tool; Plaso, `debugfs`, `mke2fs` and `ewfmount` are `tool_request` id `forensics-tools`.

## 1. Sleuth Kit — read the filesystem without mounting it

```bash
mmls disk.raw                                  # partition table; offsets are sectors
fsstat -o 2048 disk.raw                        # filesystem type, label, last mount/write times
fls -r -m C: -o 2048 disk.raw > work/body.txt  # body file of every entry (add -d for deleted entries only)
mactime -b work/body.txt -d -z UTC 2026-12-01..2026-12-03 > evidence/disk/timeline.csv
istat -o 2048 disk.raw <inode>                 # NTFS: $STANDARD_INFORMATION and $FILE_NAME times side by side
icat  -o 2048 disk.raw <inode> > evidence/disk/<name>.bin
```

E01 input works directly when Sleuth Kit has libewf, otherwise through `ewfmount`'s `ewf1`. Recovered files are samples (hash, `chmod a-x`).

## 2. Known-positive: plant a canary, then find it deleted

Prove the toolchain before reading silence in the case image (ext2 keeps the block pointers of a deleted file, which makes the toy recoverable; ext3/ext4 usually do not, so real recovery there is carving or the journal):

```bash
mkdir -p toy/tree && echo "canary-7f3a" > toy/tree/canary.txt && echo keep > toy/tree/keep.txt
mke2fs -q -t ext2 -d toy/tree toy/img.ext2 2M          # image from a directory, no root needed
debugfs -w -R "rm canary.txt" toy/img.ext2              # delete it (toy image only)
debugfs -R "ls -d /" toy/img.ext2                       # deleted entries show as <inode>:  <12> (20) canary.txt
debugfs -R "cat <12>" toy/img.ext2                      # -> canary-7f3a
fls -d toy/img.ext2 ; icat toy/img.ext2 12              # the same through Sleuth Kit, if installed
```

If the Sleuth Kit pair does not print the canary, fix the tooling before running them on the evidence.

## 3. NTFS timestomp check

`istat` prints `$SI` and `$FN` times. `$SI` is writable from user mode; `$FN` is updated by the kernel on create/rename/move. Flags worth a second look: `$SI` created earlier than `$FN` created, `$SI` times with zero sub-second digits next to non-zero `$FN` ones, `$SI` before the volume's creation. False positives: files copied or moved legitimately also update `$FN`, so a lone `$SI < $FN` on a downloaded or installed file is weak; the `$MFT` record sequence, `$UsnJrnl` entries and `$LogFile` give the corroborating second artifact. Chainsaw's `dump` command reads an extracted `$MFT` (`chainsaw dump '$MFT' --json`) when Sleuth Kit is not the route. A claim of timestomping needs two artifacts.

## 4. Plaso super-timeline

```bash
plaso-log2timeline --storage-file work/case.plaso --hashers sha256 disk.E01     # all partitions/VSS prompt: add --partitions N --vss_stores all|none --unattended
plaso-psort -o dynamic -w evidence/disk/super.csv work/case.plaso "date > '2026-12-01 00:00:00' AND date < '2026-12-03 00:00:00'"
plaso-pinfo work/case.plaso                                                   # what parsers produced
```

(`plaso-log2timeline --parsers list`, `--info`.) The unfiltered timeline is millions of rows: narrow with a time window around a lead from memory, EVTX or the network capture, then widen. Use `--unattended` or a partition/VSS prompt stalls the session.

## 5. Artifact table — what each proves and what it does not

| Artifact | Proves | Does not prove | Reader |
|---|---|---|---|
| Prefetch (`C:\Windows\Prefetch\*.pf`) | Executable ran; run count; last up to 8 run times | Servers often have it disabled; absent ≠ not run | Plaso `prefetch`, libscca `sccainfo` |
| Shimcache (AppCompatCache), Amcache | The path existed / was seen by the loader | **Not execution** (Shimcache); Amcache carries SHA-1 and first-seen | `chainsaw analyse shimcache SYSTEM --amcache Amcache.hve` |
| UserAssist, BAM/DAM | GUI/user-attributed launches, last run | Per-user hives needed (`NTUSER.DAT`) | RegRipper `rip`, `regipy` |
| `$UsnJrnl:$J`, `$LogFile` | File create/rename/delete sequence with times | Journal wraps; busy volumes keep hours | Plaso `usnjrnl`, `mft_dump` |
| LNK, Jump Lists, ShellBags | User opened a file/folder, including removable and network paths | Opening ≠ content read | Plaso, `lnkinfo` |
| SRUM (`SRUDB.dat`) | Per-app network bytes and CPU over ~30–60 days | Needs the SOFTWARE hive to decode | `chainsaw analyse srum --software SOFTWARE SRUDB.dat` |
| Browser SQLite (History, Cookies) | Visits, downloads, search terms | A database is evidence that can run code: a planted view can call the CLI's `edit()`, which runs a command. Copy it with its `-wal` file, then `sqlite3 -safe 'file:History?mode=ro'` on the copy. `immutable=1` ignores the `-wal`, so the newest rows are missing: use it only where no `-wal` exists | `sqlite3 -safe` |
| AI coding-agent files (`~/.claude.json`, `.mcp.json`, editor MCP configs, session transcripts) | Which MCP servers were configured, with what command, URL and credentials; transcripts show what the agent was asked and ran | A config is not a run: corroborate with process and network records. Store paths differ per product and version; list them from the image. Paths: `skill_ref('llm-testing-mcp', 'architecture-enum')` | `find`, `jq` |
| Linux `auth.log`/`secure`, `journalctl --file F --utc`, `last -f wtmp`, `lastb -f btmp`, `utmpdump` (these three are not in the image: operator-provisioned) | Logins, sudo, sshd, session times | Text syslog has no year/zone | native |
| Linux persistence set: cron dirs, `systemd` units under `/etc` and `~/.config`, `authorized_keys`, `/etc/ld.so.preload`, shell rc files, SUID list | Footholds that survive reboot | Package-owned files are expected: verify against the package manager before calling one new; a preload entry on a live host: `skill_ref('linux-host-methodology', 'linux-persistence')` | `find`, `rpm -Va --root`, package db |

## 6. Anti-forensics to expect

Log clearing (see `references/evtx-and-logs.md`), timestomping (above), file wiping (`$MFT` entries survive with no content; look for the tool's prefetch/amcache), VSS deletion (`vssadmin delete shadows` in command lines), and an image taken after the actor cleaned up: say what the image can no longer show.

## Cleanup

`work/body.txt`, `work/case.plaso` and the toy image are yours to remove by exact name after the report; recovered files and timelines in `evidence/` stay.

## Completion

A canary known-positive ran before the case image; every file claim names partition offset, inode/record and both timestamp sets where NTFS; the timeline window and its source are stated; recovered files are hashed and non-executable.
