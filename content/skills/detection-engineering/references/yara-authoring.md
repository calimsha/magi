# YARA and YARA-X Authoring

YARA matches byte patterns in files and process memory. YARA-X is the Rust rewrite, CLI `yr`. `command -v yara yarac`, else `tool_request` id `forensics-tools`, which has no `yr`.

## 1. Anatomy

```yara
rule LAB_Toy_Marker_Dropper
{
    meta:
        description = "Fixture-only: PE-headed file carrying the lab marker; no real sample involved"
        author = "lab"
        date = "2026-12-03"
        reference = "internal fixture set fx/yara"
    strings:
        $marker = "TOYMARKER-7f3a" ascii wide
        $cfg    = { 54 4F 59 43 46 47 ?? ?? 00 }   // "TOYCFG" + 2 wildcard bytes + NUL
    condition:
        uint16(0) == 0x5A4D and filesize < 1MB and $marker and $cfg
}
```

Rule names: letters/digits/underscore, not starting with a digit, case sensitive, ≤128 characters. `meta` is free-form; keep description, author, date, reference, and a `hash` of the analysed sample when one exists.

## 2. Strings and modifiers

| Need | Syntax |
|---|---|
| Text | `"abc"`; modifiers `nocase`, `ascii`, `wide` (UTF-16LE), `fullword`, `xor`, `base64`/`base64wide`, `private` |
| Hex | `{ E2 34 ?? C8 A? FB }` wildcards (nibble-wise), `{ F4 23 [4-6] 62 B4 }` jumps, `( 62 B4 | 56 )` alternatives, `~00` "not this byte" (YARA 4.3+) |
| Regex | `/ab[0-9]+c/` with `nocase`; costly when unanchored |
| Count / position | `#a > 2`, `@a[1] < 100`, `$a at 0`, `$a in (0..1024)` |
| Sets | `2 of ($s*)`, `any of them`, `all of ($a, $b)`, `for any i in (1..#a) : ( @a[i] > 100 )` |

## 3. Conditions that make a rule specific

- **Magic first**: `uint16(0) == 0x5A4D` (MZ); for a real PE add `uint32(uint32(0x3C)) == 0x00004550`. ELF: `uint32(0) == 0x464C457F`. Left-to-right evaluation lets cheap tests skip expensive ones.
- **Size bound**: `filesize < 5MB` stops scanning large unrelated files.
- **Structure over strings**: the `pe` module (`pe.imports("kernel32.dll","VirtualAlloc")`, `pe.number_of_sections`, `pe.imphash()`), the `math` module (`math.entropy(0, filesize) > 7.5`), `hash` module for exact samples.
- **Combine independent evidence**: a unique string **and** a structural property (config layout, section name, import set) beats three strings from one function.
- Write for the *family's stable parts* (config format, protocol markers, decryption routine bytes), not for the sample's build artefacts (compile time, paths).

## 4. Performance

YARA extracts fixed "atoms" from strings to prefilter; rules without a good atom scan every offset.

- Strings shorter than 4 bytes, strings of repeated bytes, and hex beginning with wildcards (`{ ?? ?? 4D 5A }`) have no useful atom.
- Unanchored regex with `.*`, large or unbounded jumps (`[-]`, `[0-5000]`) cost the most.
- Put the cheapest, most selective test first; avoid `for` loops over every match unless bounded.
- Measure: `yara -S rules.yar target` prints per-rule statistics; YARA-X (`yr`, operator-provisioned) reports the slowest rules with `yr scan --profiling` where the build has `rules-profiling`. Compile with `yara --fail-on-warnings` (or `yarac`) in CI.

## 5. Safe fixtures: no live malware in the test loop

A positive fixture is a **benign synthetic file carrying the rule's marker**, produced by a script, not a copy of a sample. A rule derived from a real sample (static analysis under `skill_ref('forensics-methodology', 'malware-isolated-lab')`) is tested on a sanitised construct: the matched bytes wrapped in a neutral container, never a runnable file. Fixture generator (stdlib):

```python
import pathlib
pathlib.Path("fx/pos").mkdir(parents=True, exist_ok=True); pathlib.Path("fx/neg").mkdir(parents=True, exist_ok=True)
MZ = b"MZ" + b"\x00" * 62
cases = {
 "pos/mz_marker_cfg":        MZ + b"TOYMARKER-7f3a" + b"TOYCFG\x01\x02\x00",
 "pos/mz_wide_marker":       MZ + "TOYMARKER-7f3a".encode("utf-16le") + b"TOYCFG\xff\xee\x00",
 "neg/text_note_with_marker": b"notes: TOYMARKER-7f3a TOYCFG\x01\x02\x00",       # right strings, no MZ
 "neg/mz_without_marker":    MZ + b"TOYCFG\x01\x02\x00",
 "neg/mz_marker_no_cfg":     MZ + b"TOYMARKER-7f3a",
 "neg/oversize":             MZ + b"TOYMARKER-7f3a" + b"TOYCFG\x01\x02\x00" + b"\x00" * (1 << 20),
}
for name, data in cases.items(): pathlib.Path("fx", name + ".bin").write_bytes(data)
```

Run (classic YARA; swap `yara` for `yr scan` under YARA-X):

```bash
for f in fx/pos/*; do yara -w toy.yar "$f" | grep -q . || echo "MISS (false negative): $f"; done
for f in fx/neg/*; do yara -w toy.yar "$f" | grep -q . && echo "HIT (false positive): $f"; done
```

No output means the rule passed. The same cases give identical results under YARA-X.

## 6. Corpus and tooling cautions

- **Goodware run**: scan a clean OS directory the operator provides (`yara -r -w rules.yar /clean/usr/bin`) with zero hits as the bar; every hit is read before the rule ships. Add `-z <bytes>` to skip huge files, `-p N` threads.
- **Compiled rules are code-adjacent**: YARA ≥ 3.9 needs `-C` to load `yarac` output and warns that compiled rules from untrusted sources can execute malicious code. Compile your own source; do not load someone else's compiled file.
- **YARA vs YARA-X**: YARA-X enforces stricter regex syntax (`--relaxed-re-syntax` mimics old behaviour) and has `yr fmt` for formatting; verify a rule on the engine the deployment runs.
- **Client data**: strings lifted from a client's files are client data; a rule shipped to a third party contains none of it.
- In-memory scanning: `yarascan.YaraScan --yara-file rule.yar` in Volatility 3 (`skill_ref('forensics-methodology', 'memory-triage')`).

## Completion

The rule compiles with warnings as errors on the target engine; every positive fixture hits and every negative (wrong container, partial evidence, oversize) stays silent; the goodware run has zero unread hits; meta fields and the analysed sample's hash are present.
