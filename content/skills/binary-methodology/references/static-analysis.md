# Static Analysis — Triage, Disassembly, Custom Formats

Scope/ROE and workflow: see `binary-methodology`. Static analysis locates the objective without running the binary.

## Triage

```bash
file target.bin                    # type, arch, stripped/static
sha256sum target.bin               # identify against known samples
strings -n 8 target.bin | head -50 # languages, paths, build hints
readelf -h target.bin              # entry point, headers
readelf -d target.bin | head       # dependencies, RPATH (dynamic linking story)
```

**Entropy check for packing**: a section with ~7.99 bits/byte entropy is compressed or
encrypted. Then identify the packer: packer signatures (UPX is self-announcing in strings),
section names (`UPX0/UPX1`, `.themida`, `.vmp`), entry point outside `.text`. UPX-class
packers unpack with the packer's own `-d` — anything that survives that (or a commercial
protector) is an unpacking project: run to the OEP dynamically
(`references/dynamic-analysis.md`) rather than fighting it statically.

Stripped binaries: string references, imports, and call graphs are the navigation.

## Strings and imports as a map

- `strings` grouped by origin: error messages point at the routines that check them
  (find the string's xref, find the check); format strings name the parsing logic; URLs,
  registry keys, and config paths name the I/O surface.
- **Imports are the capability inventory**: `readelf --dyn-syms`/`objdump -T` for ELF,
  `objdump -p` on PE. `execve`/`system` present = the program can run things; crypto
  imports (`EVP_*`, `CryptEncrypt`) = a crypto section to understand; network imports
  (`socket`, `connect`) = remote surface.
- For a **network service**, the imports plus the main loop's call structure sketch the
  protocol handler table before any deep reading.

## Disassembly vs decompilation

Disassembly (radare2) for: precise control flow, instruction-level oddness (ROP-relevant
gadgets, anti-debug tricks, manual unpacking). Decompilation (Ghidra) for: *understanding a
routine* — the decompiler output is what you actually read for logic; keep the disassembly
open beside it for the instruction-level truth. Default loop:

For Ghidra's real GUI/headless executable paths (the short name is a zsh alias),
see `binary-methodology` `SKILL.md` before starting exec/jobs.

```
r2 -A target.bin        # analyze (fn+aa); name functions from strings/xrefs as you go
Ghidra: import → auto-analyze → find main (entry) → read the decompile of the
        functions main calls → annotate: rename, retype, add comments as understanding lands
```

Ghidra annotations (rename, retype, comment) are the scratch memory: a function renamed to what it
does is a fact you never re-derive. radare2 scripting (`r2 -q -c ...` or r2pipe) for repeated pattern sweeps
(all calls to a dangerous import, all comparisons against constants).

**When the code doesn't match the answer, check for self-modifying code, indirect jumps
through computed tables, and anti-disassembly tricks** (jumps into instruction bodies,
opaque predicates): the disassembler's linear view is a suggestion, not ground truth —
dynamic disassembly (`references/dynamic-analysis.md`) breaks ties.

## Custom encodings and VM obfuscation

Challenge-format patterns, in the order they usually pay off:

| Shape | Recognition | Approach |
|---|---|---|
| Custom base/encoding | alphabet constants (non-standard base64 alphabets, XOR key loops) | find the decode routine, reimplement it (in-script, not hand-decoded) |
| Serial/check routines | input compared against a transform of itself | understand the transform, invert or satisfy it — never brute-force what algebra inverts |
| VM/bytecode obfuscation | a giant `switch` on a byte, dispatch table, virtual regs/stack | identify the handlers, the VM's register file, and the bytecode format; write a disassembler for the bytecode — the *program* is the bytecode, the binary is just its interpreter |
| Flag-scatter / integrity checks | hashes compared against input regions | the comparison chain is the oracle; understanding it usually short-circuits brute force |
| Anti-debug/anti-VM clusters | `ptrace`, timing, CPUID, `rdtsc`, registry/file probes | enumerate, neutralize by patching or by feeding the check what it expects — keep a list of every bypass applied, for reproducibility |

A VM-obfuscated target is a two-stage project: the interpreter (small, readable — analyze
it fully) first, then the bytecode program, read with the disassembler you built for
its format.

## Persistence of findings

Every static fact worth keeping goes into the evidence file with its address/offset and
meaning — "0x401a2e: the input-length check, `cmp rax, 0x20`; bug candidate: no bound before
`read` at 0x401b60."

## Next steps

- Unsafe operation located (unbounded copy, format string, input-derived allocation size, or
  the check/routine the objective sits behind) → `references/dynamic-analysis.md` to confirm it
  under gdb with a crashing or marker input.
- Corruption confirmed with controlled state → `references/memory-corruption.md` for the exploit
  arc.
