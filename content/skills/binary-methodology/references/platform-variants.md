# Platform Variants — Windows PE, ARM64, Kernel/LPE: What Carries Over from the Linux x86-64 Lane

Operator-provisioned tools used here: check `command -v rabin2 readelf checksec`, `command -v qemu-aarch64 gdb-multiarch`
(else `tool_request` id `foreign-arch`),
`command -v ROPgadget ropper`; Windows debugging needs a Windows test VM with WinDbg/cdb (`cdb.exe`) — a Linux pod has none.
If a required tool is missing, hand back its exact prerequisite; workers do not install it (`rules/core.md` §5). Other
branches may continue without claiming the missing coverage.

Scope/ROE: `references/memory-corruption.md` and `references/dynamic-analysis.md` are written for **Linux x86-64
(glibc)**. This reference says which parts transfer to Windows PE, AArch64 and kernel targets, which do not, and what to
run instead; it has no full exploit walkthroughs. If the assignment needs one and the host
tooling is absent, hand back the prerequisite. Kernel exploit code never runs on an engagement host
without its explicit gate (below).

## What transfers unchanged, what does not

| Idea | Linux x86-64 lane | Windows PE | AArch64 | Kernel |
|---|---|---|---|---|
| Static triage, Ghidra/radare2, entropy, packers | yes | yes (PE sections, imports/exports, resources, overlay) | yes | `vmlinux`/`.ko`/driver `.sys` static work |
| Crash triage loop (fault → registers → distance to pointer) | gdb | WinDbg/cdb | gdb-multiarch / qemu gdbstub | QEMU gdbstub or oops/KASAN/panic log |
| Mitigation inventory before exploit work | `checksec` | PE header flags + loader config (below) | ELF GNU property + CPU features (below) | boot cmdline, `/proc/cpuinfo`, sysctls (below) |
| ROP/code-reuse | `pop rdi; ret` | x64 `rcx,rdx,r8,r9` convention; `VirtualProtect`/`VirtualAlloc` finishes; leak a module base (`ntdll`/`kernel32`), not libc | `ldp x29, x30, [sp], #N; ret` shapes, args `x0–x7` | kernel ROP/stack pivot under SMEP/SMAP |
| libc offsets, one_gadget, ret2libc, House-of-X | yes | **no** (different allocator and libraries) | glibc/bionic offsets of that target | **no** (SLUB/slab, not glibc) |
| Build-specific exploit offsets | libc build decides | `ntdll`/module build decides | libc + kernel build decide | exact kernel build + config decide |

## Windows PE

**Inventory the binary's mitigations** (flags in the PE optional header `DllCharacteristics`, plus the load config):
`DYNAMIC_BASE` (ASLR), `HIGH_ENTROPY_VA`, `NX_COMPAT` (DEP), `GUARD_CF` (Control Flow Guard), `NO_SEH`, `FORCE_INTEGRITY`;
`/GS` stack cookies (the security cookie in the load config), SafeSEH table (**32-bit only**), `/CETCOMPAT` (CET shadow stack),
`/guard:xfg` where built. On a Windows test host: `dumpbin /headers /loadconfig app.exe`, or `winchecksec app.exe` if provisioned.
On the pod: `rabin2 -I app.exe` (canary/nx/pic fields) and read `DllCharacteristics` with `pefile` if installed (`python3 -c "import pefile;pe=pefile.PE('app.exe');print(hex(pe.OPTIONAL_HEADER.DllCharacteristics))"`);
`0x40` dynamic base, `0x20` high-entropy VA, `0x100` NX compat, `0x4000` CFG, `0x400` no-SEH. The *host* matters as much as the binary: SEHOP, system-wide ASLR, and hardware-enforced stack protection are OS settings.

**What the mitigations change**: 64-bit PE exception handling is table-based (no stack SEH chain to overwrite — the x86 SEH overwrite is a
32-bit technique and needs the absent-SafeSEH/SEHOP conditions); CFG restricts indirect-call targets, so function-pointer overwrites need a valid-target pivot; with
CET shadow stacks active on a supporting OS/CPU a plain return-address overwrite faults at `ret` (the same budget statement as `references/memory-corruption.md`).
Write the one-line mitigation budget into evidence before choosing an approach.

**Debugging (Windows test VM)**:
```text
cdb -z crash.dmp -c "!analyze -v; .ecxr; k; q"       # batch triage of a dump (WinDbg: same commands)
gflags.exe /p /enable target.exe /full               # page heap: overflows fault at the faulting instruction; /disable to undo
!heap -p -a <address>                                # who owns the faulting heap block (with page heap)
```
`!analyze -v` classifies the crash; the `!exploitable` extension (MSEC) adds a rough exploitability label —
a hint, not a verdict. Windows Time Travel Debugging records a run for replay. Record the exact OS build: Windows heap
(segment heap vs NT heap/LFH) and library behaviour are build-specific, so "works on my VM" carries the thrash-rule caveat
(`rules/core.md` §9). Page-heap is what you enable for the triage loop (`references/fuzzing-crash-triage.md` has no Windows fuzzer lane; WinAFL/libFuzzer-on-MSVC
are operator-side tools).

## AArch64 (ARM64)

**Static/dynamic setup without hardware**: `qemu-aarch64 -L /usr/aarch64-linux-gnu ./target` runs a dynamically linked arm64 Linux ELF (the `-L` sysroot provides
the loader and libc); `qemu-aarch64 -g 1234 -L … ./target` waits for a debugger: `gdb-multiarch -q ./target -ex 'set architecture aarch64' -ex 'target remote :1234'`.
pwntools: `context.update(arch='aarch64', os='linux')` and `ELF`/`ROP`/`process([...])` against the qemu launcher; `ROPgadget --binary ./target --arch arm64` and
`ropper --arch ARM64` find gadgets. qemu-user is **not** the device: its ASLR, heap layout, CPU feature set and kernel differ, so a
chain that works there is a lab result, not an engagement result.

**Differences that change the exploit**:
- The return address lives in `x30` (LR); non-leaf functions save it with `x29` in the frame record, and the epilogue is
  `ldp x29, x30, [sp], #N; ret`. A *leaf* function never saves LR, so there is no stack return address to overwrite in it.
- Arguments go in `x0–x7`: gadgets that load `x0` (`ldr x0, [sp, …]; ret`-shapes) replace `pop rdi; ret`; `ret2csu`-style gadgets are the `ldp` chains at the end of `__libc_csu_init` where the libc still has them.
- **PAC** (pointer authentication: `paciasp`/`autiasp`/`retaa`) signs LR with a key and context; a corrupted return address fails authentication on `ret`. **BTI** (`bti c`/`bti j` landing pads)
  restricts indirect branch targets. **MTE** probabilistically detects tag mismatches on tagged memory. Detect: `readelf -n ./target | grep -a -E 'BTI|PAC'` (GNU property note, "AArch64 feature: BTI, PAC"),
  disassembly with `paciasp`/`autiasp`/`bti` at function heads, and on the host `grep -E 'paca|pacg|bti|mte' /proc/cpuinfo` (the `Features` line). A binary built with `-mbranch-protection=standard` marks both; as for CET, a mark means *compatible*, the host's CPU/kernel decides enforcement.
- **A signed return address can replace the stack protector** (RET PAC and no `__stack_chk_fail`): a chain that
  overwrites `__stack_chk_fail` then has no target. Inventory the target's own failure and init paths, such as a routine
  run once at initialisation.
- **Apple Memory Integrity Enforcement** (iPhone 17 and Air)
  is synchronous MTE with typed allocators and protected tags, always on for the kernel and over 70 userland
  processes: an access into a neighbouring allocation, or through a pointer to memory since freed and retagged, faults
  at the access. Overflow inside one allocation and reads of uninitialised memory are not caught, and an
  uninitialised-memory leak works there: classify
  the bug that way before planning. Android MTE is not the same: its tags can leak to speculative attacks.
- Android/bionic and glibc differ on allocator and hardening; identify the libc before choosing a heap technique (`references/memory-corruption.md` heap section).

## Kernel exploitation and public LPE binaries

**A kernel write may need no KASLR leak on arm64 Android.** The linear map's base is not randomised and Pixel loads
the kernel at a fixed physical address, so writable kernel data such as `modprobe_path` has a computable alias
(read/write, not executable). Check on a rooted lab device of the same model: `grep -i kernel /proc/iomem` on two
boots; an unchanged physical base means the alias holds. Not universal (the Samsung S25 randomises the load address),
and a precondition of exploitation, not a finding.

**Applicability check before any code runs** (all read-only on the target):
```bash
uname -r; cat /proc/cmdline                                   # kernel build; nokaslr/nopti/nosmap present?
grep -o -w -E 'smep|smap' /proc/cpuinfo | sort -u             # CPU-side SMEP/SMAP
cat /sys/devices/system/cpu/vulnerabilities/meltdown          # KPTI state
sysctl kernel.kptr_restrict kernel.dmesg_restrict kernel.unprivileged_bpf_disabled user.max_user_namespaces
lsmod | head                                                  # is the affected module loaded?
apt changelog "linux-image-$(uname -r)" 2>/dev/null | grep -n 'CVE-' | head   # Debian/Ubuntu backports; rpm -q --changelog kernel | grep CVE- on RPM distros
```
A kernel's *upstream version number does not decide vulnerability*: distribution kernels backport fixes. Decide with the distro's own advisory/changelog for that
package version (the `cve` helper's job, `skill_ref('cve-research', 'sources')`), then check the preconditions (the module/feature must be present: e.g. unprivileged user namespaces for netfilter reachability).

**Running an LPE PoC from an advisory or a public repository** — decision order:
1. Read the source. Compile it in the pod from reviewed source; never run a precompiled binary from a repository on an engagement host.
2. Reproduce on a lab VM that matches the target kernel build and config (same distro kernel package, same sysctls). Note whether it needs a race, how many tries, and its failure mode.
3. A kernel exploit can **panic or corrupt the target kernel**: on an engagement host this is a `noise`+`state-change` gate item
   (maintenance window, explicit approval, reboot as the only revert). Without that approval the lab reproduction plus the applicability check is the deliverable.
4. Evidence: the PoC source commit/hash, kernel build, `id` before/after in the lab, the reproduction rate. Remove binaries and
   artefacts afterwards (`record_cleanup`).

**Lab kernel debugging** (`qemu-system-x86_64` is not in the image: operator-provisioned): `qemu-system-x86_64 -kernel bzImage -initrd rootfs.cpio.gz -append "console=ttyS0 nokaslr" -cpu qemu64,+smep,+smap -s -S -nographic`
then `gdb vmlinux -ex 'target remote :1234'` (`-s` opens the gdbstub on 1234, `-S` halts at start). `nokaslr`/`nosmep`/`nosmap`/`nopti` boot parameters turn individual mitigations
off for lab understanding; the exploit's real budget is with them *on*. Writing a new kernel exploit, or running syzkaller (`syz-manager -config ...`) to find kernel bugs, is
research work outside a standard engagement: state it as out of scope and hand it back unless the assignment explicitly covers it.

## Next steps

- Platform mitigations inventoried and a crash exists → `references/memory-corruption.md` for the arc, with the platform substitutions above.
- Need the fuzzing lane for the Linux/source or binary-only case → `references/fuzzing-crash-triage.md`.
- A patched and an unpatched build exist for the vulnerable component → `references/binary-diffing.md`.
- Root obtained on a host in scope → `skill_ref('linux-host-methodology', 'linux-privesc')` / `skill_ref('windows-host-methodology', 'windows-privesc')` for the engagement-side framing.
- Mobile app native library (`.so` in an APK) on arm64 → `skill_ref('mobile-methodology', 'android')` for the artifact side, this reference for the binary side.
