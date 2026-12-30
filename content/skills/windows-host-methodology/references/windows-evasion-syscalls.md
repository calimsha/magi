# Windows Evasion — Injection Primitives & Sysmon Telemetry

Executing shellcode when the canonical injection trio is signatured, the Sysmon events your actions generate, and PPID/cmdline laundering. Hub: `references/windows-evasion.md`; loaders: `references/windows-evasion-loaders.md`.

## Detection-aware execution primitives

donut hands you shellcode; this is the menu for *executing* it when the
canonical trio (`VirtualAllocEx` + `WriteProcessMemory` +
`CreateRemoteThread` in a remote process) is what the EDR keys on. Ranked
roughly by detection surface:

| Primitive | Mechanics | Why it's quieter |
|---|---|---|
| **Self-injection, local thread** | `VirtualAlloc` in your own process → copy → `NtCreateThreadEx` (indirect syscall) | No cross-process handle opens; the Sysmon story is one image-load + one thread in a process that already had a reason to run |
| **Module stomping** | `LoadLibrary` a plausibly-legit signed DLL into your process, `VirtualProtect` + overwrite its `.text` with shellcode, execute | The executable memory is *backed by a signed module* — defeats unbacked-RWX-memory detections |
| **Section/mapping injection** | `NtCreateSection` over a legit signed file → map RW + write shellcode → remap RX → execute | Memory region is file-backed by a benign image; no anonymous RWX allocation at all |
| **Callback execution** | Pass your shellcode address where an API expects a callback: `CertEnumSystemStore` (crypt32), `EnumWindows`/`EnumDesktops` (user32), `EnumDateFormatsEx` | No thread creation, no allocation *pattern* — execution comes from a legitimate API's dispatch |
| **Fiber execution** | `ConvertThreadToFiber` → `CreateFiber(shellcode)` → `SwitchToFiber` | No new OS thread — Sysmon sees no thread-create; fiber is userland-scheduled |
| **APC queue** (`QueueUserAPC` on an alertable thread of your own process) | Shellcode runs when the thread enters an alertable wait | Thread creation avoided; classic pattern but userland-hooked — use the syscall form |
| **Thread hijacking** | `SuspendThread` an existing (own-process) thread, rewrite its context RIP to shellcode, resume | No CreateRemoteThread event; context-change is the flag — cheaper than the trio, not invisible |
| **Early Bird** (`CreateProcess` suspended + `QueueUserAPC` before resume) | APC executes as the *first* thing the new process does | Process starts "already compromised" — classic, well-signatured, listed for completeness |

Two rules: (1) **execute in a process that has a reason to exist** — a stager
spawned with a plausible parent and cmdline passes; `svchost.exe` spawned from
your implant's user-writable path is an alert; (2) **one primitive, once** —
each distinct injection API call is another telemetry row; the quietest chain
is the shortest.

### Sysmon awareness — the events your actions generate

Sysmon events from kernel callbacks can't be avoided — make them uninteresting:

| Sysmon EID | Fires when | What it records / classic tell |
|---|---|---|
| 1 — Process Create | any process starts | Full cmdline, hashes, parent; **PPID + cmdline are your story — see laundering below** |
| 3 — Network Connect | outbound connection | Process ↔ IP pair — implants beaconing from `powershell.exe` are a top alert signature; beacon from a plausible binary |
| 6 — Driver Load | any driver loads | **BYOVD shows up here first** — see the gated section |
| 7 — Image Load | DLL loads | `wbemcomn.dll` from a weird path, or a *fresh* ntdll map (your unhooking) |
| 8 — CreateRemoteThread | cross-process thread | The canonical injection tell — every row above avoids generating it |
| 10 — ProcessAccess | a handle to another process is opened | Granted-access `0x1010` on `lsass.exe` = the mimikatz signature; even `execute-assembly` of a credential tool lands here |
| 11 — File Create | file written | Your on-disk drop; path + extension is the triage signal |
| 13 — Registry SetValue | registry write | Persistence writes; also your `TamperProtection` attempts |
| 22 — DNS Query | any resolution | C2 domains; a never-before-seen DGA-looking name is an alert on its own |
| 25 — Process Tamper | image hollowing detected | If you're seeing 25 fire, you're already caught |

**PPID spoofing** — `UpdateProcThreadAttribute` with
`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` spawns your child under a
plausible parent (`explorer.exe`, `services.exe`). The EID-1 record shows
the spoofed lineage; what still burns you is *consistency* —
`explorer.exe` parent but a session-id mismatch, or an interactive-session
parent from a service context. Spoof into a parent that matches the
session you're actually in.

**Cmdline spoofing** — create the process suspended, rewrite the PEB's
`RTL_USER_PROCESS_PARAMETERS.CommandLine` (UNICODE_STRING + buffer), then
resume: Sysmon's EID-1 snapshot captures the faked command line because
the process hasn't "started" yet when you patch. The binary path in
EID 1 is still real — pair with a renamed/copied binary whose name matches
the faked line, or it reads as a mismatch on triage.

Both laundering tricks are for the **real-EDR tier**; in a lab/CTF they are
cosmetic.
