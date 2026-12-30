# Dynamic Analysis — Running, Tracing, Debugging

Scope/ROE: a binary from an engagement is untrusted code — it runs sandboxed in the pod,
never on the host (`rules/core.md`). Verify tools before use.

## Sandboxed first run

Before any debugger: run it and watch what it does.

```bash
# what does it touch? file, network, process activity — in order of intrusiveness
strace -f -e trace=file,network,process ./target
ltrace -f ./target                        # library-call level: malloc, strlen, fopen...
```

- `strace` answers: what files/config does it read, what does it bind/connect to, does it
  fork, does it exec anything. The syscall trace *is* the I/O inventory for a service or
  agent binary.
- `ltrace` answers: how does it use the library layer (parsing sizes, `malloc` of
  input-derived sizes — a heap-overflow lead).
- Note anti-analysis behavior on the first run (crashes under trace, works without):
  timing/`ptrace` checks, covered below. Record environment-dependent behavior (runs as
  root vs not, file presence checks) rather than "fixing" it silently — the checks are
  themselves findings.

Network services: run with a listener port bound to loopback in the pod, and drive it with
a known-good session first (netcat/scripted I/O), capturing traffic — the protocol's
on-the-wire shape is often clearer from one capture than from the parser code.

## The gdb workflow (gef/pwndbg)

The base loop:

```
gdb -q ./target            # gef/pwndbg auto-loads if installed
starti                      # stop at the true entry (before libc setup)
info functions / info proc mappings
break *<addr>               # from the static pass
run <input>
x/32gx $rsp                 # inspect the corruption window
```

- Break at the *dangerous operation* found statically (the `read`, the `strcpy`), not at
  the crash — the crash is late; the question is what the buffer looked like when it was
  filled.
- **Crash triage** (`gdb -q ./target core` or run to crash): faulting instruction, the
  registers at fault (is an input-controlled value in `rip`/`rsp`? — control achieved;
  just a wild pointer? — a DoS with a corruption lead), the corrupted region vs the
  buffer's real bounds, and the distance from the buffer start to the smashed pointer —
  that offset is the exploit's first draft (`references/memory-corruption.md`).
- Watchpoints (`watch`, hardware-accelerated) for "where does this value get clobbered
  from" — cheaper than re-reading code.
- Core dumps: `ulimit -c unlimited` and the kernel's core pattern keep every crash for
  later analysis.

**pwntools as the I/O harness**: once past triage, stop driving the target by hand —
`process()`/`remote()` + `gdb.attach()` from the exploit script gives you the debugger on
the exact process your exploit is talking to, and the script *is* the reproducible
artefact that lands in evidence.

## Anti-debug and anti-analysis

Recognize, then neutralize — and log every neutralization:

| Check | Signal | Countermeasure |
|---|---|---|
| `ptrace(TRACEME)` self-attach | fails if a debugger is already attached | patch the check out; run under a stub |
| timing (`rdtsc`, alarm deltas) | slow under instrumentation | patch the comparison; reduce tracing during timed sections |
| `/proc/self/status` TracerPid reads | debugger detection | patch or fake the read |
| breakpoint scanning (`int3` in .text) | detects software breakpoints | use hardware breakpoints; patch the scan |
| anti-VM (CPUID, MAC, disk artifacts) | refuses in the sandbox | document the check (it's a finding); only then decide to spoof |

Confirm *why* it detects, remove the detection with the smallest patch (the
conditional jump, not the whole routine), and keep the patched binary alongside the
original in evidence with the patch documented.

## Fuzzing

With a wide input surface and no source, fuzz before reading: `references/fuzzing-crash-triage.md` (build paths, harness, bounds, triage). Take each deduplicated crash through the gdb loop above.

## Operational hygiene

- Long-running debug/fuzz sessions are **jobs** (`job_start`), with logs to
  `/workspace/recon/` or `/workspace/tmp/` per the workspace rules — the debugger
  transcript stays out of your context; read bounded tails.
- Persistent interactive work (a gdb session you're driving, a netcat dialogue with the
  service) runs in a **session** (`session_open/send/read`), never as a one-off exec.

Keep the debugger's screen out of your context: trim the gef/pwndbg context sections when
installed (`set context-sections …` for pwndbg, `gef config context.layout …` for gef) and
work with explicit commands (`x/`, `bt`, `info reg`); plain gdb has no context screen at all.
Read a full screen when one is genuinely needed with `session_read(lines=N, max_chars=…)`.
For crash triage, prefer batch mode with output to a file:
`gdb -q -batch -ex run -ex bt -ex 'info reg' ./target > /workspace/tmp/crash.txt 2>&1`,
then grep the file and read the interesting lines.

## Next steps

- Crash triage shows an input-controlled value in `rip`/`rsp` or a smashed pointer with a
  measured offset → `references/memory-corruption.md` (mitigation budget, then offset →
  control → chain).
- Crash reproduced but the routine around the faulting address and the input path into it are
  unmapped → `references/static-analysis.md` (name the routine, find the check that failed to
  bound the input).
- Crash with no controlled register stays a DoS finding with the crashing input as evidence
  (`SKILL.md` Method notes, document crashes).
