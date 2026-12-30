# Decompilation — .NET, Java, Native Triage

Operator-provisioned tools used here: check `command -v ilspycmd`, `command -v dotnet-ildasm`, `command -v monodis`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: offline artifact work; decompiled code is read with the same discipline as
source. Tools below are "if installed" — verify with `command -v`; a missing
decompiler is a stop-and-surface, not a reason to disassemble by hand (`rules/core.md` §5).

## Identify the runtime first

`file` + `strings` on the main binary decides the lane:

| Signal | Lane |
|---|---|
| `mscoree`/`_CorExeMain` imports, `.NET` metadata in sections | .NET — decompile to C# |
| `JAVA`/`.class` strings, `.jar` files in the install, `META-INF/MANIFEST.MF` | Java — decompile to Java |
| Packer/protector signatures, native C/C++ | `binary-methodology` (`skill_ref('binary-methodology', 'static-analysis')`) |

## .NET

- **ILSpy-class GUI** on a Windows session (dnSpy/ILSpy — operator-side; ask in the
  hand-back if the pod lacks it and it materially changes the work).
- **CLI on the pod** (if installed): `ilspycmd Assembly.dll > /workspace/recon/dump.cs`,
  `monodis`, `dotnet-ildasm`-class tools; for resources, `strings` + embedded-resource
  extraction.
- Read order: the entry assembly first (the EXE next to the main window), then referenced
  assemblies from the install tree — decompile only what the call graph reaches.
- .NET specifics worth a targeted pass: obfuscator usage (dotfuscator/ConfuserEx-class
  names — deobfuscation is its own project; note and route to `binary-methodology`),
  `Assembly.Load`/reflection-driven plugin loading (user-writable plugin dir = privesc
  lead, see `privesc-config.md`), `Rijndael`/hardcoded-key crypto with keys in `Strings`,
  licence checks (`LicenseProvider`, `Registry` reads, signed-XML checks — see
  `secrets-memory.md` for the client-side-check assessment), `Process.Start` and shell-out
  sinks reachable from IPC/named-pipe handlers.
- NuGet package references in the manifest: version → known-advisory check (verify the
  advisory applies before writing it up; `code-audit-methodology`'s version-matrix
  workflow applies to decompiled code as much as source).

## Java

- **Decompiler (if installed)**: jadx (handles modern bytecode), CFR, Procyon, Fernflower-
  class tools. `jadx App.jar --output-dir /workspace/recon/jadx` (check `command -v jadx`).
  First unpack if needed: `unzip App.jar -d jar/` to see the class layout and
  `META-INF/MANIFEST.MF` (Main-Class, Class-Path — leads to every jar on the classpath).
- **Packaging variants**: nested/uber-jars need per-jar decompiles; custom classloader
  apps (install-dir `.jar` loading, JNLP-era clients) tell you where the app expects
  *user-writable* jars — privesc lead (`privesc-config.md`).
- Java specifics worth a targeted pass: JNDI/RMI/deserialization sinks reachable from
  network or IPC input (`web-injection-deserialization` covers the gadget chains:
  `skill_ref('web-injection-deserialization', 'java')`), `Runtime.exec`/`ProcessBuilder`
  command construction from user-controlled strings, hardcoded JDBC URLs + credentials
  (`secrets-memory.md`), signed-jar verification done in-process (licensing), RMI/JMX
  endpoints exposed by the client's own runtime (`internal-methodology` middleware
  reference: `skill_ref('internal-methodology', 'middleware')`).

## Native (C/C++)

Triage only: `strings` for URLs/hosts/paths/flags, `readelf -d` for dependencies, imports
(`objdump -T`/`readelf --dyn-syms`) for API-level story (which crypto — OpenSSL?
SChannel? Schannel/CNG imports?), config-file reads. Real reversing — crypto
identification, protocol decode, memory corruption — is `binary-methodology`
(`skill_ref('binary-methodology', 'static-analysis')`); don't disassemble by hand what a
decompiler lane would have given you for free had the app been managed code.

## Evidence

Decompiled source goes under `/workspace/recon/` (it's mapping output, not proof);
the *finding* cites the file:line and the dynamic confirmation, not the dump itself.
Hardcoded secrets found in decompiled code go to `/workspace/evidence/` + `record_cred`
reference (`rules/core.md` §7/§8) — never pasted into notes.
