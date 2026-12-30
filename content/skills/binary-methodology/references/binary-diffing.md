# Binary Patch Diffing — n-day Root Cause from a Fixed and a Vulnerable Build

Operator-provisioned tools used here: check `command -v ghidriff`, the Ghidra install path in `binary-methodology`
(`/opt/tools/ghidra/support/analyzeHeadless`) and `GHIDRA_INSTALL_DIR`, `command -v bindiff`, `command -v dpkg-deb 7z cpio`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it (`rules/core.md` §5).
Other branches may continue without claiming the missing coverage.

Scope/ROE: diffing two binaries is offline artifact work in `/workspace`. A *trigger* built from the diff is run only
against an owned lab instance of the vulnerable build; running it at a client host is an exploitation step that needs
the engagement's `state-change`/`noise` gate and explicit authorisation, and a crash-class PoC is the ceiling unless the assignment says otherwise.

Use this when the advisory (or the version check) says *a fix exists* and you hold, or can obtain, both builds, but
no source: the diff names the vulnerable function; the source-side equivalent is
`skill_ref('code-audit-methodology', 'patch-diff-version-matrix')`. A shipped binary next to its public source is a
source diff, not this reference.

## Step 1 — pin the pair and the claim

Record before opening a tool: product, the **vulnerable** build and the **first fixed** build (exact version strings, `sha256`
of each file), the advisory/CVE text and its bug class (an added length
check, an integer-overflow guard, a `free` followed by NULLing, a lock). Advisory lookup for a version is the `cve`
helper's job (a handler gives it the exact product, version and the file it came from; other roles hand the fingerprint back). Pick the *adjacent* pair:
the build immediately before and the one that carries the fix.

## Step 2 — get the two files comparable

| Source of the builds | How to extract the one binary |
|---|---|
| Debian/Ubuntu package | `apt download <pkg>=<version>` for each, `dpkg-deb -x pkg.deb out_old/` |
| RPM | `7z x pkg.rpm -oout_old && (cd out_old && cpio -idmv < *.cpio)`, one directory per version |
| Windows cumulative update | `expand -F:* update.msu dest\` then `expand -F:* inner.cab dest\`; Winbindex (`winbindex.m417z.com`) lists the exact file versions per update; the patched DLL/driver is what you diff against its pre-update twin |
| MSI/installer | administrative install (`msiexec /a pkg.msi /qn TARGETDIR=dest`) or a 7-Zip extraction; compare the same relative path |
| Firmware image | `references/firmware.md` extraction, diff the same path from both images |
| Vendor downloads | the two installers, extracted as above |

Comparability checks: **same architecture, same compiler family/flags, same section layout**; a rebuild with a
different compiler or optimisation level makes the diff mostly noise. Use the vendor's debug info or the OS symbol server when it exists (ghidriff `-s <symbols-dir>`), otherwise match `FUN_…` functions by strings/xrefs.

## Step 3 — run the differ

**ghidriff** (Ghidra-based; installs with `pip install ghidriff` and needs `GHIDRA_INSTALL_DIR`):
```bash
export GHIDRA_INSTALL_DIR=/opt/tools/ghidra
ghidriff old/libparse.so new/libparse.so -o /workspace/recon/diff-libparse      # writes markdown + JSON diff
# useful flags: --min-func-len N (skip tiny stubs), --force-diff (arch/symbol mismatch), --max-ram-percent 80, --engine VersionTrackingDiff
```
The Markdown report lists *added*, *deleted* and *modified* functions with a side-by-side decompile of each modified one.

**BinDiff** (needs a disassembler export): export each binary with the BinExport extension (Ghidra's BinExport extension ships in
the BinDiff package; IDA and Binary Ninja have plugins) to a `.BinExport` file, then open the pair in BinDiff's UI or run its command line (`bindiff --help` for the
current flags — the CLI takes the two exports and writes a `.BinDiff` result). The similarity/confidence columns rank matches.

**Diaphora** (IDA-first, exports each binary to SQLite and diffs the databases; read its README for the current Ghidra/Binary Ninja support).

**radare2 fallback** for a quick same-binary-family check: `radiff2 -AC old new` (function-level) — lower fidelity than the above.

Which one: ghidriff when only Ghidra is installed (the pod default); BinDiff for existing BinExport files
or call-graph-aware matching on a large target; do not hand-roll a differ.

## Step 4 — triage the diff to the one patch that matters

1. **Drop noise first**: functions whose only change is relocation/address, register allocation or inlining
   (decompile bodies equal modulo names), compiler-version churn, build-id/version strings, and unrelated feature work.
2. **Rank the remainder** by closeness to the advisory: parsing/decoding functions, functions that take a length/count/
   offset from input, allocation and copy sites, reference-counting/free paths, permission checks. A changed function with a
   *small* diff (one added compare + early return) is the typical fix; a function with a rewritten body is a refactor.
3. **Read the added check against the bug class**: a new `if (len > MAX) return -1;` before a `memcpy` = bounds fix; an added
   `if (a > UINT_MAX - b)` = integer overflow; a `ptr = NULL` after `free` or a moved `free` = lifetime; a new lock = race;
   a new `access`/`ACL`/`token` call = authorisation. Match to the advisory text; mismatches mean you are in the wrong function.
4. **Find who calls it**: the input path from the reachable entry point (network handler, file parser, IPC method) to
   the changed function — the callers show the attacker-controlled parameter and any earlier checks.
5. **Write the trigger hypothesis** in one sentence: "input field X larger than Y reaches `memcpy` at <addr> in <function>".

Completion criterion: one function named, the vulnerable operation and its missing check pinpointed in the old build,
the added check confirmed in the new build, and the input path to it traced — or a stated reason the diff does not
explain the advisory (stripped, rebuilt, fix in another binary — check every changed file of the update, not just the one you suspected).

## Step 5 — confirm in a lab, with a negative control

Run the old build in the pod (sandboxed, `references/dynamic-analysis.md`) with the hypothesised input; observe the fault (sanitizer
or gdb, `references/fuzzing-crash-triage.md` classifies it). **Negative control**: the same input against the fixed build
must not fault. A reproduction that also "works" on the fixed build is a different bug or a bad trigger. Version-check the
target's *actual* build the same way you pinned the pair; a client host on the fixed build is not vulnerable no matter what the lab shows.

## Evidence

Under `/workspace/evidence/`: the pair table (versions, hashes, source of each file), the diff report, the decompiled old/new
function pair with the changed lines marked, the trigger sentence, and the old/new-build reproduction transcripts.

## Next steps

- Vulnerable function reachable through a parser with no known trigger → fuzz it from the diff's entry point: `references/fuzzing-crash-triage.md`.
- Control-flow corruption confirmed and exploitation is in scope → `references/memory-corruption.md`; Windows/ARM64/kernel builds → `references/platform-variants.md`.
- Source available after all → `skill_ref('code-audit-methodology', 'patch-diff-version-matrix')`.
- Advisory/CVE lookup and applicability for the deployed version → the `cve` helper (`skill="cve-research"`) with product, exact version, and the file it came from.
