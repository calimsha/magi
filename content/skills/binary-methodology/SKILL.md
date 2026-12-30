---
name: binary-methodology
description: "Binary and firmware testing covers static analysis, debugging, fuzzing and crash triage, patch diffing, memory corruption, mitigations and exploit development. Static and dynamic binary analysis and memory-corruption exploitation — triage of unknown executables (file type, hashes, packers, symbols), disassembly and decompiler workflow (Ghidra/radare2), custom encodings and VM-obfuscated challenge formats, dynamic analysis and debugging (gdb with gef/pwndbg, strace/ltrace, anti-debug), mitigations and their bypasses (NX, ASLR/PIE, canaries, RELRO), and exploit development from crash to shell (stack/heap overflow, format strings, ROP/ret2libc, ret2csu, one-gadget). Also fuzzing campaigns with sanitizer/CASR triage, n-day binary diffing (ghidriff/BinDiff), and the Windows PE, ARM64 and kernel variants of the Linux x86-64 lane. Use when the target is an executable, firmware image, or crash dump rather than an HTTP surface — reversing boxes, pwn challenges, embedded/unknown binaries on an assessment, or explaining a service crash."
cwe: [CWE-120, CWE-121, CWE-122, CWE-125, CWE-134, CWE-416, CWE-787]
---

# Binary Methodology — Reversing & Exploitation

Two modes: **understand** (reversing — the answer is in the binary: a flag, an algorithm, a protocol) and **exploit**
(pwn — memory corruption to code execution under input you control). Exploitation starts with enough static
understanding to find the input path and the unsafe operation, then moves to dynamic confirmation.

Pod toolset: Ghidra, radare2, gdb with gef/pwndbg, pwntools, ROPgadget/ropper, checksec, one_gadget. Verify presence before
planning around a tool (`rules/core.md` §5).

`ghidra` is an interactive zsh alias, not an exec/job executable. Launch the files
directly: `/opt/tools/ghidra/ghidraRun` (GUI) or `/opt/tools/ghidra/support/analyzeHeadless`
(headless job). The JDK floor is per release: read `application.java.min` in
`/opt/tools/ghidra/Ghidra/application.properties`; set `JAVA_HOME` only if the launcher
reports no supported JDK. Hand back an absent prerequisite; do not install it.

## Triage order

1. **`file`, hashes, entropy** — type, arch, stripped?, packed? (`references/static-analysis.md`).
2. **Mitigation inventory** — `checksec`: NX, PIE, canary, RELRO determine the exploitation
   budget before any crash work (`references/memory-corruption.md`).
3. **Run it in the pod, sandboxed** — behavior, prompts, input format
   (`references/dynamic-analysis.md`).
4. **Static pass** — locate the objective (input handling, the check, the interesting
   routine) before reading everything.
5. **Dynamic/exploit loop** — hypothesize from static, confirm or crash dynamically,
   repeat.

## Using the references

| Area | Reference |
|---|---|
| Triage, strings/imports/sections, disassembly & decompiler workflow, packers, custom VMs and puzzle formats | `references/static-analysis.md` |
| Sandboxed runs, strace/ltrace, gdb workflow (gef/pwndbg), anti-debug, crash triage | `references/dynamic-analysis.md` |
| A crash holding your bytes: mitigations & bypasses, stack/heap overflow exploitation, format strings, ROP/ret2libc/ret2csu, one-gadget, heap attacks | `references/memory-corruption.md` |
| Firmware image unpacking — binwalk/unblob extraction, squashfs/UBI/JFFS2 filesystems, emulation, hardcoded credential/key hunting, hardware access notes | `references/firmware.md` |
| Tracing a configuration setting into a compiled component when only the binary is available: UTF-16/ASCII strings, references, the default at the read call, script-side corroboration, what the trace does and does not establish | `references/config-trace.md` |
| A parser with no source; fuzzing campaigns (libFuzzer/AFL++ source and binary-only builds, persistent mode, structured formats a mutator does not get past), sanitizer builds, CASR/ASan crash dedup and classification | `references/fuzzing-crash-triage.md` |
| n-day root cause from a patched and an unpatched build: extraction, ghidriff/BinDiff/Diaphora, diff triage, lab confirmation | `references/binary-diffing.md` |
| What carries over from the Linux x86-64 lane to Windows PE (WinDbg, PE mitigations), AArch64 (PAC/BTI, MTE/Apple MIE, qemu-user) and kernel/LPE (applicability, arm64 KASLR, gating) | `references/platform-variants.md` |

## Method notes

- **Read source when it exists.** A shipped binary next to its source (or a binary built
  from a known open-source version) makes this a `code-audit-methodology` job — diff against
  the upstream version, don't reverse what you can read. Version → CVE paths:
  `skill_ref('code-audit-methodology', 'patch-diff-version-matrix')`.
- **Fuzzing beats reading** for a parser with no source and no symbols: get a crashing input, then let the
  crash point at the bug (`references/fuzzing-crash-triage.md`). A from-scratch parser
  model for a format a fuzzer already explores is the anti-pattern `rules/core.md` §5 names.
- **Both builds in hand beat guessing**: an advisory plus a patched and an unpatched binary is a diff
  job (`references/binary-diffing.md`), not a reversing marathon.
- **The memory-corruption reference is Linux x86-64.** A Windows PE, AArch64 or kernel
  target starts with `references/platform-variants.md`; tooling the pod lacks (WinDbg, hardware) is handed back as a prerequisite.
- **One sectioned evidence file per challenge/binary**: triage facts, the static findings
  that matter (addresses with their meaning), the exploit reasoning, the final working
  input. The deliverable explains the *bug*, not just the shell.
- **Document crashes** even when not exploited: a crash reachable from network input is a
  finding (DoS at minimum) with the crashing input as evidence.

## Next steps

A binary whose bug is in the *input handling of a network service* becomes a service-level
exploitation problem once code execution lands — `internal-methodology` for post-exploitation.
Embedded firmware unpacking that yields keys/configs routes to evidence handling
(`rules/core.md` §8) and the credential-handling standard; the unpacking-to-analysis workflow
is `references/firmware.md`; source recovered from a firmware image switches to
`code-audit-methodology`.
An image still on the board → `skill_ref('hardware-methodology', 'flash-storage')`; a verdict that rests on secure
boot → `skill_ref('hardware-methodology', 'boot-update-trust')`.
A desktop GUI application (Electron, .NET, Java, native client) is a *deployed app*,
not a bare binary — its local-attack-surface and traffic workflows are
`thick-client-methodology`; only its actual reversing (packing, custom crypto,
memory corruption) stays here. Firmware from an OT/IoT device unpacked via
`references/firmware.md` feeding a process-control assessment routes to
`ot-ics-methodology` for the live-network safety framing; a firmware-derived
device met over BLE routes to `wireless-methodology`.
A crash-triage pile from a campaign you ran itself goes through `references/fuzzing-crash-triage.md`; a crash found by the
`thick-client-methodology` loopback/IPC review comes here for the memory-safety half.
