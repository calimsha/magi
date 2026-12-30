# Memory Corruption — Mitigations & Exploit Development

Scope/ROE: exploits run against the
engagement's targets only; a crash PoC is a finding (`rules/core.md` §7 — record the class,
not a payload dump). The offsets, mitigation table and heap sections below assume **Linux x86-64
glibc**; for a Windows PE, AArch64 or kernel target start with `references/platform-variants.md` and
bring its mitigation budget back here.

## Mitigations first (they set the budget)

`checksec` (pwntools: `pwn checksec ./target`) before anything else:

| Mitigation | Blocks | Cost when on |
|---|---|---|
| NX (no-exec stack) | shellcode on the stack | route to ROP — code reuse, not injection |
| ASLR / PIE | fixed addresses | need a leak, or partial overwrite/bruteforce where entropy is weak (32-bit, forked children re-randomize nothing, `vsyscall` remnants) |
| Stack canary | linear stack smash to saved RIP | leak the canary (format string, byte-wise oracle), or corrupt past it via a pointer, or find the one path that never touches it |
| Full RELRO | GOT overwrite | find a different writable function-pointer/exit-handler target |
| PIE + canary + NX + RELRO | the default set | the exploit becomes: leak (any one) → chain — budget a leak primitive early |
| CET shadow stack / IBT | return-address overwrite (shadow stack faults at `ret` when the copies differ); indirect call/jmp to non-`ENDBR` targets (IBT) | a plain saved-RIP ROP chain faults even with a perfect offset: record it, then look for a non-return control transfer (function pointer/vtable/exit-handler corruption) rather than tuning gadgets |

**CET recognition** (`checksec`/pwntools may not show it; absence there is not evidence it is off).
Both halves must hold: the binary and its libraries are marked, *and* the host enables it.
- Binary: `readelf -n ./target | grep -a -E 'SHSTK|IBT'` reads the GNU property note
  (`x86 feature: SHSTK` / `IBT`); a mark only means the build is compatible.
- Host: `user_shstk` in `/proc/cpuinfo` (CPU + kernel support); a running process shows
  `x86_Thread_features: shstk` in `/proc/<pid>/status`. Userspace shadow stacks need CPU
  support, a kernel built with `X86_USER_SHADOW_STACK` (not disabled by `nousershstk`) and a
  loader/libc that enables it (the loader calls `arch_prctl`; the kernel does not read the
  note itself). Kernel docs list only userspace shadow stack and kernel IBT as supported
  on 64-bit Linux, so do not assume user-space IBT enforcement.
- Decision: marked but not enabled on the target host/CPU = the ROP arc is unchanged;
  enabled = state the budget in evidence before building a chain. Your lab host's CPU says
  nothing about the target's (the target's libc/kernel/CPU decide, as with offsets).

Write the one-line mitigation budget into evidence as soon as checksec runs: the set decides the exploit's shape.

## Stack exploitation → ROP

The standard arc for a network service or setuid binary:

1. **Offset** — from the dynamic crash triage: distance from the buffer to the saved RIP.
   Confirm cyclically (`pwntools cyclic`/`cyclic_find`) rather than by hand-padding.
2. **Control** — RIP holds a controlled value: confirm with a marker, then decide the
   target instruction.
3. **Chain** — with NX: `ROPgadget`/`ropper` over the binary (and libc once known) to build
   `pop rdi; ret` + argument + function, or a `syscall; ret` sequence for a direct
   `execve("/bin/sh")` / `mprotect+rwx` finish. Keep chains position-independent-ish by
   using binary-relative gadgets while the binary's base is the only known one.
4. **ret2libc** — when the service's libc is the natural gadget source: leak libc's base
   via a `puts(puts@got)`-style first stage (write the GOT entry to stdout), then a second
   payload with the resolved libc — pwntools `ELF`/`ROP` automate the symbol math that is
   error-prone by hand. Version discipline: the *remote* libc decides offsets
   (`strings`/symbol-hash check against your local copy; a mismatch is the #1 cause of
   works-locally-fails-remotely).
5. **ret2csu / one-gadget** — for argument setup when direct gadgets are missing
   (ret2csu: the `__libc_csu_init` register-load sequence, absent from binaries linked against
   glibc 2.34 or later), and `one_gadget` for a
   single-address shell when register/stack constraints at the pivot satisfy its
   requirements (read the constraint list before betting the chain on it).

**Stack pivot** when the controlled window is smaller than the chain: leave a bigger
payload in a known location (a `read` into .bss, a `send`-echoed buffer) and pivot with a
`leave; ret`/`xchg rsp, rXX; ret`-class gadget.

## Format strings

`printf(user_controlled)` is a read and a write primitive, not just an info leak:

- `%p`/`%s` walk the stack: leak canary, PIE base, libc pointers.
- `%n` writes: arbitrary address (direct arg positioning `%,N$n`) — GOT overwrite when
  RELRO is partial, saved-pointer corruption, or canary-guarded frame bypass.
- pwntools `fmtstr` automates the offset mapping; verify the leak is stable across runs
  before building the write on top of it.

## Heap

glibc-centric; the concepts generalize.

- Overflow into adjacent chunk metadata → `tcache` poisoning (corrupt
  a freed tcache entry's next pointer to get `malloc` to return an arbitrary address) →
  overlap or targeted allocation (a function-pointer-holding struct at the poisoned
  address).
- **Safe-linking (glibc ≥ 2.32)**: fastbin/tcache `next` pointers are stored mangled,
  `(slot_address >> 12) ^ pointer`, and chunks must be `MALLOC_ALIGN`-aligned. A raw overwrite of `next` no
  longer yields a chosen allocation: a **heap address leak is a precondition** (the `next` of
  the last-freed entry in an otherwise empty bin is the mangled key `slot >> 12` itself, so
  leaking it recovers the key), and the target must be aligned. Check the libc version before
  choosing a poisoning primitive; below 2.32 the plain overwrite applies.
- **No hooks from glibc 2.34** (`__free_hook`/`__malloc_hook` finishes do not work); the finishes are: `exit`-handler chains (`__exit_funcs`
  / `initial` fs: pointers), vtable-adjacent targets (`House of...`-class techniques for
  the specific target), or plain function-pointer structs in the heap.
- **House-of-X selection is a version question**: the working technique for a given glibc
  (tcache stashing, House of Apple/Botan/Emu depending on
  version) must match the target's libc — identify the libc version *first*, pick the
  technique *second*; a memorized technique against the wrong version is the
  thrash rule (`rules/core.md` §9).

## Reliability and hygiene

- An exploit is finished when it is *repeatable*: run it 5× consecutively; note the
  reliability and its causes (timing-dependent reads, alignment assumptions, ASLR-luck).
- One sectioned evidence file per challenge: offsets with meanings, the chain structure,
  the libc identification method, the final script. The notes explain *why each stage exists*,
  the part a reviewer can verify (`rules/core.md` §3).
- Non-exploited corruption is still a finding: crash input + faulting register state +
  "DoS, with a control-corruption lead at offset N" — record it, hand it on.
- Remote exploitation of an engagement service runs through the exec/jobs discipline
  (`rules/core.md` §4; `roles/handler.md` "Work the loop, stop at the boundaries" for sessions): listener on the allocated port, sessions for interactive shells,
  jobs for the exploit's driver loop.

## Next steps

- Code execution on a network service lands a shell → `skill_ref('internal-methodology', 'c2-shells')`
  to catch and stabilize it; post-exploitation beyond the proof then runs under that skill and its
  gates.
- Crash or corruption without controlled execution → record the DoS-with-lead finding above and
  hand it back; a controlled-execution attempt resumes from `references/dynamic-analysis.md` crash
  triage.
