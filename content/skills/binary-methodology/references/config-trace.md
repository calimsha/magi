# Tracing a Configuration Setting Into a Compiled Component

Use when a behaviour depends on a configuration setting (an option, a registry or settings key, a feature flag) and
only the compiled component is available, not its source or the deployed configuration. Scope and workflow:
`binary-methodology`.

## Steps

1. **Collect the vocabulary in both encodings.** Compiled Windows and .NET-style components keep names as UTF-16;
   others as ASCII. Search both for the setting's name and its neighbours (section name, sibling options):
   ```bash
   strings -a -n 6 component.bin | grep -i 'settingname'
   strings -a -n 6 -e l component.bin | grep -i 'settingname'   # 16-bit little-endian
   ```
2. **Locate the literal and its references.** Give the string's address and find what points at it in the
   disassembler (cross-references, or `r2 -qc 'izz~settingname; axt @ addr'`). A literal with no reference may be
   dead data; several references mean several readers, so list each.
3. **Read the default at the call.** The routine that reads a setting takes the name and a default; the default is
   an argument loaded just before the call (a constant, or a string address). Read it from the instructions, not
   the decompiler alone, and note its type (number, boolean, string).
4. **Corroborate with script-side code.** Scripts, templates or configuration loaders shipped next to the
   component often repeat the same read with a default (`get('name', 0)`). If they agree, the reading is likely
   right; if they differ, record both and which is closer to the call you traced.
5. **State what the trace establishes and what it does not.**
   - It establishes: the component reads this setting, from here, with this default.
   - It does not establish that the branch using the value is the one that applies it (read the code after the
     call, or run it), nor what the deployed configuration holds. The code gives the default; the deployment may
     override it.
6. **Name the one query that settles it.** The deployed value is data: a single read of the setting from the
   configuration store or the admin page, by someone allowed to read it. Write that query down, with where it runs,
   and leave the finding at "default only" until it has been run.

## Negative result

No reference to the literal after both encodings and likely aliases (concatenated names, a table of names built at
start-up) does not show the setting is unused. Say "not found by string search" and give the encodings and
patterns tried.
