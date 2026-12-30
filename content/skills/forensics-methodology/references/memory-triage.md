# Memory Triage — Volatility 3

Memory shows what was *running*: processes that never touched disk, injected code, live connections, command lines. Prerequisite: the image is hashed (`references/evidence-intake.md`) and `command -v vol` finds Volatility 3 (invocation `vol -f image <plugin>`). Plugin lists: `vol --help | grep -E 'windows\.|linux\.'`.

## 1. Symbols decide whether anything works

- **Windows**: Volatility derives the symbol table from the kernel's PDB GUID/age and, when it has none cached, downloads the PDB from Microsoft's symbol server. A pod with restricted egress fails here with a symbol error, not a clean result. Ask the operator for a staged symbol pack, or run with `--offline` against what is on disk, and hand back the missing prerequisite rather than reading a failed run as "nothing found".
- **Linux**: the ISF JSON must match the kernel **banner exactly** (compile time, gcc version). `vol -f image banners` prints it; pre-built tables live in <https://github.com/Abyss-W4tcher/volatility3-symbols>; otherwise `dwarf2json linux --elf <debug-kernel> > kernel.json` from the matching debug package, which may not exist for an old kernel. A worker does not install or build either: hand back naming the banner and the missing table.
- **macOS**: analysis is deprecated in Volatility 3 (2.28 warns); do not promise macOS memory coverage.

## 2. Identify, then prove the layer works

```bash
vol -f mem.raw windows.info | tee evidence/mem/info.txt           # build, arch, KDBG/PDB, system time
vol -f mem.raw windows.pslist | tee evidence/mem/pslist.txt       # known-positive: rows, System(4), smss, csrss...
```

A `pslist` with zero rows is a layer or symbol failure, never "no processes". Record `Volatility 3 Framework <version>` from the banner line with each output.

## 3. Windows triage ladder

| Question | Plugin | Read it as |
|---|---|---|
| What was running, and what hid? | `windows.pslist`, `windows.psscan`, `windows.pstree` | In `psscan` but not `pslist`: exited, or unlinked. A PPID with no matching process is normal for exited parents; an unlinked *live* process is not |
| How was it started? | `windows.cmdline`, `windows.envars` | Command line, working dir; encoded PowerShell, `rundll32` with no arguments |
| Who is talking? | `windows.netscan`, `windows.netstat` | Owner PID, remote address, state; connection *creation* times place the beacon in the timeline |
| Injected or unpacked code? | `windows.malfind`, `windows.vadinfo --pid N` | Private `PAGE_EXECUTE_READWRITE` regions with an `MZ` header or position-independent code; JIT engines (browsers, .NET, Java, some AV) are the standing false positives |
| Loaded modules, handles | `windows.dlllist --pid N`, `windows.handles --pid N` | DLLs from user-writable paths; a handle to `lsass.exe` held by an unexpected process answers "was LSASS touched" without extracting secrets |
| Persistence in memory | `windows.svcscan`, `windows.registry.hivelist`, `windows.registry.printkey --key 'Software\Microsoft\Windows\CurrentVersion\Run'` | Service binary paths, Run keys |
| Files cached in memory | `windows.filescan`, then `windows.dumpfiles --virtaddr 0x... -o evidence/mem/dump` | Recovered file = a sample: hash, `chmod a-x`, `references/malware-isolated-lab.md` |
| Pattern sweep | `yarascan.YaraScan --yara-file rule.yar` (also `windows.vadyarascan`, `linux.vmayarascan` where present) | Rules from `skill_ref('detection-engineering', 'yara-authoring')` |

**Process-tree sanity.** `System(4)` → `smss.exe` → `csrss.exe`/`wininit.exe`/`winlogon.exe`; `wininit.exe` → `services.exe` and `lsass.exe`; `services.exe` → `svchost.exe` (with `-k`); `winlogon.exe` → `userinit.exe` → `explorer.exe`. Suspect: Office or a PDF reader parenting `cmd`/`powershell`/`wscript`/`mshta`; a second `lsass.exe` or one not under `wininit`; a system-process name running from a user-writable path; `svchost.exe` not under `services.exe`.

## 4. Linux triage

`linux.pslist` / `linux.pstree`, `linux.bash` (history held in shell memory, survives deleted `.bash_history`), `linux.lsmod` (modules; compare with `/sys/module` on the disk image), `linux.ip.Addr`, `linux.sockstat`, `linux.sockscan` (2.28; finds socket structures by scanning, so ones no process list leads to), `linux.malware.process_spoofing` (2.28; a process name that disagrees with its executable or command line), `linux.elfs`, `linux.malware.check_creds`, `linux.malware.malfind` (anonymous `rwx` mappings: the documented indicator), `linux.kmsg`, `linux.boottime` (anchor for the time-offset check).

Malware plugins live under `windows.malware.` and `linux.malware.`; the short names (`windows.malfind`, `linux.check_creds`) are deprecated aliases that a later release removes: take the name `vol --help` lists.

**Windows event logs from memory.** A memory image can give logs no disk image came with: MemProcFS 5.19 or later (`memprocfs -device mem.raw -mount <empty directory>`; on Linux the mount needs FUSE) recovers the files the event log service holds open, under `sys/eventlog` of the mounted tree: `eventlog_original/` (exact bytes, zeroes where memory was unreadable), `eventlog_repaired/` (what Chainsaw can open) and `eventlog_parsed/` (text). `-forensic 1` adds the timeline and Amcache under `forensic/`. It is outside the tool manifest: ask with `gate_request(kind="operator")`. Keep the original beside any repaired file you cite; a recovered record is single-source until a second artifact agrees, and a missing one proves nothing.

## 5. What not to extract

`windows.hashdump`, `windows.lsadump`, `windows.cachedump` and LSASS minidumps pull credential material out of the image. On a **client** IR job that is outside the question being asked: answer from handles, malfind and EVTX instead, and name the choice in the handoff. On a **lab/CTF** it is routine: write values to `evidence/` files, cite the file, and any cracking of what came out is a `crack` gate (`rules/core.md` §2).

## 6. Negative controls and limits

- Memory is a snapshot: a short-lived process may be gone, and a quiet image is not a clean host.
- `malfind` hits without an `MZ` header or recognisable shellcode on a browser or JIT process are noise until the region is dumped and read.
- Windows plugins and layouts change by build: if one errors on a new build, say so and fall back to `psscan`/`filescan` rather than guessing.
- Everything Volatility prints is UTC; do not convert until the report.

## Cleanup

Plugin caches live under `~/.cache/volatility3` in the pod; leave them. Dumped files in `evidence/mem/` are samples and stay hashed and non-executable.

## Completion

`info` and a non-empty `pslist` are recorded as the working-layer proof; every claimed process, connection or injected region cites the plugin, version, PID/offset and UTC time; dumps are hashed and flagged as samples; the credential-plugin decision is stated.
