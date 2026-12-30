
# Code Audit — C / C++

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: **reading is often the wrong tool** here. Fuzzing finds memory-safety bugs more cheaply than
review; the audit's job is usually to find the *parsers* and point a fuzzer at them. Budget accordingly and
say so in the plan.

## Where untrusted input enters

There is no route table. Build the equivalent by hand:

- **Network** — `recv`/`read` on a socket, protocol parsers, RPC dispatchers
- **File and archive parsers** — image, video, font, document, container formats
- **IPC** — pipes, shared memory, D-Bus, sockets, ioctls, driver interfaces
- **Command line and environment** — `argv`, `getenv`, especially in setuid binaries
- **Deserialization** — any custom binary format, protobuf/flatbuffer handling around
  the generated code
- **Plugin and library boundaries** — where the trust level changes

Every one is a fuzz target as well as a review target. Record them like an HTTP entry-point inventory
(`skill_ref('code-audit-methodology', 'intake-provenance')`), with `file:line` and the format each expects.

## Sink catalogue

**Buffer overflow** — `strcpy`, `strcat`, `sprintf`, `gets`, `scanf("%s")`,
`memcpy`/`memmove` with a computed length, stack arrays indexed by a parsed value.
The `n`-suffixed variants are safer but not safe: `strncpy` does not NUL-terminate on
truncation, `strncat`'s length argument is the *remaining space* not the buffer size,
and `snprintf` returns what it *would* have written — using that return value as a
length is an overflow.

**Integer issues** — overflow in a size calculation before `malloc`
(`malloc(count * size)`), signed/unsigned confusion in a bounds check (`if (len <
sizeof(buf))` with a signed negative `len` passes), truncation from `size_t` to `int`,
and `int` overflow being undefined behaviour, which lets the compiler *delete* an
overflow check it can prove cannot be reached.

**Format strings** — `printf(user_input)`, `syslog(user_input)`, and any `*printf` where
the format argument is not a literal. Read and write primitives, not just a crash.

**Use-after-free and double-free** — a pointer used after `free`, error paths that free
and then fall through, `realloc` invalidating an alias, a container holding a pointer to
a freed element. In C++: an iterator invalidated by insertion, a `string_view`/`span`
outliving its owner, a lambda capturing by reference and stored.

**Off-by-one** — `<=` where `<` was meant on an array bound, `strlen` versus buffer size
by one for the NUL, loops indexing `n` inclusive.

**Command and path** — `system`, `popen`, `execl` with a built string; `PATH` reliance in
a setuid binary; TOCTOU between `access()` and `open()`, and between `stat` and use.

**Uncontrolled resource use** — an allocation sized directly from an attacker-supplied
length field; unbounded recursion in a recursive-descent parser (stack exhaustion).

**Concurrency** — data races on a shared state that a check reads, signal handlers
calling non-async-signal-safe functions, TOCTOU on a file descriptor.

## The project's own safe idiom as baseline

A tree with a size-checked copy/format family (its own `safe_copy`, `bounded_format`,
`str_append`, a macro wrapping `snprintf`) has declared how it intends every copy to
look. The raw calls beside them are the outliers.

- **Reading step.** Inventory the family first: grep the helper definitions and read their
  bodies to confirm they check what they claim. Then grep every raw sink in the sink
  catalogue and subtract the sites that go through the family. Each remaining site is an
  outlier: read its destination size and the origin of its length.
- **Control.** A harness or sanitizer build feeding the outlier an over-long value
  (`-fsanitize=address`); the same value through the family's helper is the negative
  control that shows the family refuses it.

## Length on the wire value or a derived one

A bounds check protects only the quantity it compares. A check on the length field as
sent says nothing about the product, sum or shifted form the code allocates or indexes by.

- **Reading step.** For every length check on a parse path, write the quantity checked
  and the quantity later used to allocate, copy or index. Mark each pair where the used
  one is derived (`count * size`, `len + header`, `n << shift`, a narrowed or signed
  conversion). Read both arms: the overflow arm (the derived value wraps below the
  check) and the sign arm (a negative or narrowed value passes a signed comparison).
- **Control.** The boundary values (the largest value that passes, the smallest that
  wraps, a negative one) through a sanitizer build; the checked value in range with the
  derived one in range is the negative control.

## Footguns that survive careful review

**The `snprintf` return value.** It returns the length that *would* have been written, so
`p += snprintf(p, remaining, ...)` walks the pointer past the buffer on truncation.

**Compiler-removed checks.** A bounds check written in terms of signed overflow is
undefined behaviour, and optimizers legitimately delete it. `if (ptr + len < ptr)`
compiles to nothing.

**Macros hiding side effects and types.** A length "constant" that is a macro expanding
to a different expression at each use site.

**Custom allocators and pools.** They change what use-after-free means and defeat
sanitizer assumptions; note their presence early.

**C++ implicit conversions and operator overloads.** `operator[]` on `std::map` inserts;
a narrowing conversion in a size comparison; `std::string::c_str()` on a temporary.

**Error paths.** Most memory bugs live in the branch nobody tests; read each parser's failure handling first.

## Fuzzing first

For anything that parses a format, this is the method. A fuzzer is an instrument that needs the same
calibration as an analyser: until it has found a bug you planted, its silence means nothing.

1. **Pick the target.** The smallest function that takes bytes and a length, from the entry-point inventory
   above: one target per format or protocol state machine, taken **after** framing, checksum and decompression
   so the fuzzer does not spend its budget on a CRC.
2. **Write the harness** (libFuzzer form; it lives in a scratch directory, never in the audited tree):

   ```c
   #include <stdint.h>
   #include <stddef.h>
   int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
       parse_message(data, size);   // free what you allocate; no state carried between calls
       return 0;
   }
   ```

   Initialise once in `LLVMFuzzerInitialize`; stub or guard `exit`/`abort`/`fork` on ordinary error paths and,
   under a `-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` define in your scratch build, disable checksums and
   signatures the real caller verified first (and write that substitution into the evidence).
3. **Build** with sanitizers:

   ```bash
   clang -g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined harness.c parser.c -o fuzz_parse
   ```

   A link error naming the libFuzzer runtime means the compiler's fuzzer runtime package is absent: hand back
   that exact prerequisite. AFL++ is the alternative (`command -v afl-fuzz`, else `tool_request` id `aflplusplus`): build with
   `afl-clang-fast`, run `afl-fuzz -i corpus -o out -- ./target @@`, and use `__AFL_LOOP` for persistent mode.
4. **Seed and minimize.** Valid inputs from the project's own tests; `./fuzz_parse -merge=1 corpus_min corpus_in`
   keeps only coverage-adding seeds; a `-dict=format.dict` of magic values and keywords is worth ten minutes.
5. **Run as a bounded job** (`job_start`, log under `/workspace/tmp/`):

   ```bash
   timeout 900 ./fuzz_parse corpus_min -max_total_time=600 -timeout=5 -rss_limit_mb=2048 \
     -jobs=4 -workers=4 -print_final_stats=1
   ```

   Crashes land as `crash-<sha1>`, hangs as `timeout-<sha1>`, memory blowups as `oom-<sha1>`. A fixed budget
   and an RSS cap keep the pod usable; say the budget in the write-up.
6. **Calibrate and check coverage.** Plant a one-byte overflow behind a magic value in a scratch copy and
   confirm the same harness finds it inside the budget (the positive control for the instrument); then
   confirm the run reached the code you care about (`-print_coverage=1` or an `llvm-cov` report). A plateau at
   the framing layer means the harness sits at the wrong layer, not that the parser is clean.
7. **Triage.** Reproduce with `./fuzz_parse crash-<id>`, shrink with `-minimize_crash=1`, deduplicate by the top
   three sanitizer frames, then classify the primitive (`skill_ref('code-audit-methodology', 'poc-bar-sweep-recording')`, the memory-safety
   paragraph). A fuzzer crash is a **harness-level** fact: show that the bytes can reach the parser through the
   real entry point, past the real length, framing and authentication checks the harness skipped.
8. **Evidence.** The crash input, the sanitizer report, the `file:line` call chain from the entry point to the
   parser, and the same input run against the real binary or daemon on a local instance. A crash only the
   harness reproduces is a candidate, not a finding.

Fuzzers are conditional prerequisites: check `command -v afl-fuzz` or `command -v honggfuzz`, or that the
compiler has libFuzzer support. Missing ones are operator-provisioned: hand back the exact prerequisite.
Where fuzzing is out of scope or unavailable, say in the write-up that memory-safety coverage was
review-only, a materially weaker claim.

**Two implementations, one input (differential fuzzing).** Where the tree carries two parsers for one format
(the project's and a vendored library, a fast path and a slow path, two branches), a harness that feeds both
the same bytes and aborts when their verdicts differ finds parser differentials without a memory error: the
class behind signature-wrapping and request-smuggling bugs. The same idea across branches is
`skill_ref('code-audit-methodology', 'patch-diff-version-matrix')`, "Differential comparison".

**Other languages.** Go's native fuzzing ships with the
provisioned Go toolchain: `func FuzzParse(f *testing.F) { f.Add([]byte("seed")); f.Fuzz(func(t *testing.T, b []byte) { _ = Parse(b) }) }`
then `go test -run='^$' -fuzz=FuzzParse -fuzztime=120s ./pkg/parser` — it writes failing inputs under
`testdata/fuzz/`, so run it in a scratch copy of the package. Rust (`cargo fuzz`), Python (Atheris,
Hypothesis), Java (Jazzer) and JavaScript fuzzers are not part of the audit's provisioned toolchains: check
`command -v` or the project venv, otherwise hand back the prerequisite and say the panic/exception coverage
was review-only (`references/lang-rust.md` for panic-as-DoS).

Reading remains the right tool for **logic** bugs a fuzzer will not find: authorization decisions,
cryptographic misuse, protocol state machines, privilege drops in setuid code.

## Analysers

If CodeQL is missing, hand back that exact prerequisite; workers do not install it.
Continue Semgrep/manual review and record the missing interprocedural-analysis coverage.

- **`codeql`** (operator-provisioned: check `command -v codeql`) — C/C++ is build-traced:
  `--command='make -j'` or the project's build. Stock query suite:
  `codeql/cpp-queries:codeql-suites/cpp-security-extended.qls`.
  Good on the common patterns; heavy to build on a large tree, so run it as a
  `job_start` job.
- **`semgrep`** (installed) — banned-function sweeps and project-specific patterns; no
  build needed.
- **`ghidra`/`radare2`** (installed) — when there is no source, or to confirm what a
  compiler actually emitted for a check you suspect was optimized away.
  `ghidra` is a zsh alias; use the GUI/headless executable paths in
  `skill_ref('code-audit-methodology', 'tooling-and-reading')` for exec/jobs.
- Optional: `cppcheck`, `flawfinder` for a cheap first pass; the compiler's own
  `-Wall -Wextra -Wformat-security` output is worth reading.

## Next steps

- Building the entry-point / parser inventory → `skill_ref('code-audit-methodology', 'intake-provenance')`
- Triaging a large sanitizer or CodeQL run → `skill_ref('code-audit-methodology', 'taint-triage')`
- Confirming a crash is exploitable rather than merely a crash → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- Privilege and trust-boundary questions in a setuid or daemon context → `linux-host-methodology` `skill_ref('linux-host-methodology', 'linux-privesc')`
- Objective-C sources (Apple platform entry points, `NSLog` format strings, `NSKeyedUnarchiver`) → `references/mobile-native-source.md`
- A fixed memory-safety bug and its variants in sibling parsers → `skill_ref('code-audit-methodology', 'patch-diff-version-matrix')`
