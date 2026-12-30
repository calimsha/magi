# Fuzzing, Sanitizer Builds & Crash Triage

Operator-provisioned tools used here: check `command -v afl-fuzz afl-clang-fast afl-cmin afl-tmin` (else `tool_request`
id `aflplusplus`), `command -v clang`
(libFuzzer ships with clang's `-fsanitize=fuzzer`), `command -v gdb`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it (`rules/core.md` §5).
Other branches may continue without claiming the missing coverage.

Scope/ROE: the target runs sandboxed in the pod, never on the host (`rules/core.md`). Fuzzing the pod copy of a binary or
an owned lab instance of a service is free; fuzzing a *live target* service sends malformed input to production and is
`noise`/`state-change`-gated. Fuzzing is CPU-heavy: `nice` it, bound each run (`timeout`, `-max_total_time`), and treat
hours at full load as a `noise` gate item (`rules/core.md` §4). Crash inputs are evidence files; a crash PoC is a finding
(class and input, not a weaponised payload).

## Step 1 — choose the build path by what you have

| You have | Path | Reach |
|---|---|---|
| Source + build system | instrument at compile time: libFuzzer (`clang -fsanitize=fuzzer,address`) or AFL++ (`afl-clang-fast`/`afl-clang-lto`, `AFL_USE_ASAN=1`) | best speed and coverage |
| Source for the parser only | a harness `LLVMFuzzerTestOneInput(const uint8_t*, size_t)` calling the parse routine, built with a sanitizer | the harness *is* the work: call the real parse entry with the real arguments, one cheap state reset per call |
| Binary only (Linux) | AFL++ QEMU mode `afl-fuzz -Q …` or FRIDA mode `afl-fuzz -O …` (needs the respective mode built: the `aflplusplus` package has neither), persistent entry via `AFL_ENTRYPOINT` + persistent hook for speed | slower; no sanitizer except `AFL_USE_QASAN=1` (QEMU AddressSanitizer) |
| Binary-only network service | drive it through a loopback socket harness, or compile a preload shim that turns `recv`/`read` into file reads for AFL (`desock`-style); a stateful protocol needs a seed corpus of whole sessions | the protocol grammar is the bottleneck; use real captured sessions |
| Windows/ARM64/kernel target | outside this reference's tool lanes: `references/platform-variants.md` | state the coverage honestly |

## Step 2 — prove the pipeline on a known positive, then point it at the target

Build a 6-line owned fixture with a gated heap overflow and confirm the fuzzer finds it and the triage tools report it.
This calibrates the loop (flags, sanitizer, artifact path) so a silent campaign on the real target means "nothing found",
not "harness broken". The fixture:

```c
/* t.c — owned fixture */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){
  if(n>4 && d[0]=='F'){ if(d[1]=='U'){ if(d[2]=='Z'){ char *b=malloc(4); memcpy(b,d,n); free(b);} } }
  return 0; }
```

```bash
clang -g -O0 -fsanitize=fuzzer,address t.c -o t_lf
mkdir -p corpus artifacts && printf 'AAAAA' > corpus/seed
ASAN_OPTIONS=detect_leaks=0 timeout 60 ./t_lf -max_total_time=30 -artifact_prefix=./artifacts/ corpus
./t_lf -runs=1 artifacts/crash-*          # reproduce: prints the ASan report once, exits non-zero
```

`-artifact_prefix` ends in `/` so findings land in the directory (`artifacts/crash-<sha1>`). `-runs=1 <file>` re-executes one input: the reproduction command for evidence.
A 3-byte comparison gate like this one is found by coverage feedback; multi-byte magic or checksum gates stall a
campaign unless seeds carry the magic: add a dictionary (`-dict=fmt.dict`, one token per line), a value-profile run
(`-use_value_profile=1`), or AFL++ CMPLOG (build a second binary with `AFL_LLVM_CMPLOG=1` and pass it with `-c`).

## Step 3 — run the real campaign, bounded

**libFuzzer** (target built as above): `nice ./fuzz -max_total_time=900 -artifact_prefix=./artifacts/ -fork=4 -ignore_crashes=1 corpus/`
(`-fork=N` keeps running past crashes in child processes); `-max_len=` caps input size; merge and shrink a grown corpus
with `./fuzz -merge=1 corpus_min corpus` (the minimised set is the new seed set).

**AFL++** (source build):
```bash
export AFL_USE_ASAN=1; afl-clang-fast -g -O1 -o target_asan target.c       # ASan variant; plain build for other instances
afl-cmin -i seeds -o seeds_min -- ./target_asan @@                          # drop seeds with no new coverage
afl-tmin -i seed -o seed_min -- ./target_asan @@                            # shrink one seed
AFL_SKIP_CPUFREQ=1 timeout 900 afl-fuzz -i seeds_min -o out -- ./target_asan @@
```
`afl-system-config` (root) tunes the host; inside a container that cannot set `core_pattern` use `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1`
and accept that the host-side crash handler is not AFL's. Parallel instances: one `-M main-$HOSTNAME`, others `-S name`;
check with `afl-whatsup out/`. Run ASan-built instances for at most half the fleet. For fuzzing with an ASan binary export `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:symbolize=0:allocator_may_return_null=1`
so a sanitizer report counts as a crash; switch to `symbolize=1` for triage.

**Persistent mode** (`__AFL_LOOP` over `__AFL_FUZZ_TESTCASE_BUF`, a 10-100x speed-up for a re-entrant parser): state
leaking between iterations makes crashes that do not reproduce, so each finding counts only once the
*non-persistent* build crashes on the saved input.

**Binary-only**: the `aflplusplus` package has neither mode, so where `command -v afl-qemu-trace` finds nothing hand
that back as the prerequisite. `afl-fuzz -Q -i seeds -o out -- ./target @@` (QEMU) or `-O` in place of `-Q` (FRIDA mode), with
`AFL_ENTRYPOINT`/`AFL_EXITPOINT` or persistent-hook mode to skip start-up cost.
Pair one `-Q` instance with CMPLOG (`-c 0` with `AFL_COMPCOV_LEVEL=2`) and, if built, one with `AFL_USE_QASAN=1`.

## A format the mutator does not get past

A quiet campaign does not show the parser was exercised. In a deeply structured format (compressed stream,
bytecode) mutated bytes die at the first validity check, and a library's encoder emits only valid output, so
well-formed input with wrong meaning is never tried. Write a generator with no validator of its own, emitting
correct structure with wrong lengths, back-references and table sizes; or lift real inputs to an intermediate
form, mutate there and lower again, checking that `lower(lift(x))` behaves as `x` does. Require it to find a
planted bug before trusting silence, and reject a generator that patches raw bytes or hard-codes blobs. Proof
stays a sanitizer report from the shipped parser.

## Step 4 — triage the pile into distinct bugs, one at a time

1. **Reproduce** each artifact against the sanitizer build, then against the *original shipped binary* with the same
   bytes (`./target_original < crash` or `@@`). A crash that only the harness shows is a harness bug or an unreachable
   internal state; record and drop.
2. **Deduplicate**. A pile with one root cause is one bug. Cluster by stack: the top 3–5 frames of the ASan stack
   (`symbolize=1`) are the dedup key; for an uninstrumented binary, those of gdb's `bt`.
3. **Minimise** the input: `afl-tmin -i crash -o crash.min -- ./target_asan @@`, libFuzzer `-minimize_crash=1 -runs=10000 ./fuzz crash`.
   A minimal input shows which bytes matter, which is the exploit's first draft.
4. **Classify by the sanitizer report type**, which sets the next move:

   | Report | Reads as | Next |
   |---|---|---|
   | `heap-buffer-overflow` **WRITE**, attacker-influenced size/offset | memory corruption with a write primitive | `references/memory-corruption.md` (mitigation budget first) |
   | `heap-buffer-overflow`/`stack-buffer-overflow` **READ** | info-leak candidate, or DoS | note the leak range; it may be the ASLR-defeat half of a chain |
   | `heap-use-after-free`, `double-free`, `use-after-return` | lifetime bug; control depends on allocator reuse | gdb loop, then heap section of `references/memory-corruption.md` (libc version first) |
   | `stack-buffer-overflow` with return-address range | stack smash | offset → control → chain |
   | `SEGV` on a near-NULL address, `abort`, assertion, `std::bad_alloc`, timeout, `stack-overflow` (recursion), OOM | DoS class | record the crashing input as the finding; no control to chase |
   | UBSan `signed-integer-overflow`, `shift` | may feed a size computation | trace where the value is used (`references/dynamic-analysis.md` watchpoints) |
   | `uninitialized-value` (MSan) | information disclosure candidate | confirm the value reaches an output |

5. **Hand to the debugger**: `gdb -q -batch -ex run -ex bt -ex 'info reg' --args ./target_original crash.min > /workspace/tmp/crash.txt 2>&1`
   — read the faulting instruction, registers and the distance to the saved pointer (`references/dynamic-analysis.md` crash triage).

Completion criterion for the campaign: for each cluster, one minimal reproducer, the sanitizer report class, a yes/no on
reproduction against the *shipped* binary, and the next-action line from the table. State the campaign bounds (build, seeds, wall time,
instances, `exec/s` and coverage plateau) so "no crashes" is evidence about those bounds, not absence of bugs.

## Negative controls and false positives

- **Leaks** (`detect_leaks`) are noise for a parser campaign; keep them off unless the finding class is memory exhaustion.
- **Sanitizer-only crashes**: ASan red-zone overflows of 1–2 bytes may not corrupt anything usable in the shipped
  allocator layout; the shipped-binary reproduction decides exploitability talk.
- **Non-reproducible** crashes (persistent-mode state, timing, thread races): re-run 20×; record the ratio; a race needs a
  different tool (`rr`/TSan) and is a separate branch.
- **Harness over-reach**: an assert inside your own harness or a call with arguments the real program never passes.
- **Timeouts/OOM** are DoS findings only if reachable from the real input channel at a realistic size.

## Evidence

One sectioned evidence file per target (`SKILL.md` method notes): build line (compiler, flags, sanitizer), seed
provenance, campaign bounds, each cluster's reproducer (file path + `sha256`), the reproduction command, the sanitizer
report excerpt, and the shipped-binary result. Crash inputs are artefacts, not control-plane text.

## Next steps

- Crash with a write primitive or a controlled register → `references/memory-corruption.md` (mitigation inventory first).
- Crash reproduced but the faulting routine and the input path into it are unknown → `references/static-analysis.md`.
- Target is Windows PE, ARM64 or kernel code → `references/platform-variants.md`.
- The crashing component has public source and an advisory for this version → `skill_ref('code-audit-methodology', 'patch-diff-version-matrix')`; a patched/unpatched binary pair → `references/binary-diffing.md`.
- Network-reachable crash on an engagement service stays a DoS finding with the crashing input as evidence (`SKILL.md` method notes).
