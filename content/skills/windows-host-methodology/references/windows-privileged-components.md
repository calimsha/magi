# Windows Privileged Components — Elevated Surfaces

Elevated services, scheduled tasks, installer flows and OS policy that resolve a
path, binary name, object or input from a location a low-privileged user controls.
Each is read-only to enumerate; planting a canary or triggering the operation on
the target is a `state-change` gate, free on an owned VM. Escalation hub:
`references/windows-privesc.md`. COM IPC framing: `skill_ref('thick-client-methodology', 'ipc-local-services')`.

## MSI repair runs elevated custom actions

**Assumption:** `msiexec /fa`/`/fu` repair runs at the user's privilege,
or a cached MSI is trusted because it lives under `C:\Windows\Installer`.

**Signal:** Third-party MSI-installed software (HMI/OT, remote-management, older
enterprise clients) and a user-triggered maintenance/repair action that flashes a console.

**Where:** Read `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer`: `SecureRepairPolicy`,
`SecureRepairAllowlist` (newer builds) / `SecureRepairWhitelist` (older). Inspect an MSI's
`CustomAction` table (ORCA, if installed) for elevated deferred actions.

**Test:** Low-privileged user on an owned VM with a canary product: run
`msiexec /fa {ProductCode}` (`/fu`), watch the process tree and Process Monitor for a
child running elevated. **Proof:** SYSTEM `whoami` from the repair-spawned child, or an HKLM
canary written by its elevated action. Two classes: an elevated action opens a console
window (`conhost.exe` as a child), which the user freezes by selecting text and hijacks;
or it writes, runs or loads a file under a directory users can write to
(`C:\Windows\Temp`, `C:\ProgramData`), which the user replaces or plants first.

**Not it:** A repair with no elevated custom action prompts for no
UAC and is not an escalation; the default prompt is the control working. An allowlist
entry removes the protection for that product only. AlwaysInstallElevated is separate.

**Siblings:** Any vendor MSI with elevated deferred actions, console spawns or fixed temp
paths.

## Privileged task/service resolves an unqualified binary through PATH

**Assumption:** A scheduled-task escalation needs a writable task XML or a
writable target binary.

**Signal:** A user-startable SYSTEM task or service whose command names a bare binary
not in `System32` itself.

**Where:** The task/service command line and the machine `Path` in
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`; a binary not in
`System32` itself (e.g. `powershell.exe` in `System32\WindowsPowerShell\v1.0`).
Example: `\Microsoft\Windows\Application Experience\MareBackup` runs `CompatTelRunner.exe`,
which calls `powershell.exe` unqualified.

**Test:** As a low-privileged user, read the `Path` value and the task
(`Get-ScheduledTask -TaskName MareBackup`);
`Enable-ScheduledTask`/`Start-ScheduledTask` are `state-change` on a target. On an owned
VM, drop a canary `powershell.exe` in a user-writable directory listed in `Path` *before*
the PowerShell directory. **Proof:** a SYSTEM process running the canary (`whoami`/token).

**Not it:** A writable `Path` directory *after* the binary's own
directory, a task the user can neither start nor enable (read its security descriptor),
or a build without the task. **Siblings:** Any user-startable SYSTEM task with an
unqualified name, and services with the same command form.

## Elevated file operations follow a link you own

**Assumption:** A privileged cleaner/updater/installer deleting or writing a
path is safe because it validates the string before acting.

**Signal:** A cleaner/updater/installer or update/orchestration service maintaining files
a low user can write to.

**Where:** Cleanup/delete, installer-repair and update/orchestration services;
predictable temp names; a user-writable data dir (`C:\ProgramData\<vendor>`) passed to
`DeleteFile`/`MoveFile`/`SetFileInformationByHandle`.

**Test:** Harmless canary. Under the app's writable data path, note the directory the service
cleans, and create a second one you own holding a file of the same name. Replace the
first with a directory junction (`mklink /J`, no `SeCreateSymbolicLinkPrivilege` needed)
pointing at the second, then trigger the privileged cleanup/replace. On a target this is a
`state-change`: move the original aside and put it back after `rmdir` of the junction.
Object-manager symlink races on an owned VM only.
**Proof:** the canary behind the junction deleted/overwritten by the privileged service; capture PID/token.

**Not it:** A service opening with `FILE_FLAG_OPEN_REPARSE_POINT` or
resolving through a handle is the control working, and so is RedirectionGuard on Windows 11: a
process that opted in does not follow a junction a non-administrator made.
It is per process, so one refusal says nothing of the next service. A `..\` traversal argument is not a
reparse-point test. **Siblings:** Update/Task Host, third-party cleaners and diagnostics,
installers.

## Point-and-Print: the policy is the finding

**Assumption:** PrintNightmare is 2021 history; a Spooler service running is
not worth checking.

**Signal:** A host with non-default Point-and-Print policy or installed vendor printer drivers.

**Where:** `HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint`:
`RestrictDriverInstallationToAdministrators` absent or `1` = admin-restricted; `0` = users
may install drivers. `NoWarningNoElevationOnInstall=1` and `UpdatePromptSettings=2` remove
the prompts. Also enumerate `Get-Printer`/`Get-PrinterDriver`.

**Test:** Read-only registry check. Only on an owned VM (policy weak): as a low user add a
printer connection from a controlled print server and watch the Spooler install/load the
driver as SYSTEM. On a client host, report the config; installing a driver is `state-change`.
**Proof:** Spooler loading a canary driver as SYSTEM. **Not it:** The
default policy blocks; Package Point-and-Print installs signed drivers only, so an unsigned
custom driver does not prove it; `NoWarningNoElevationOnInstall=0` keeps the prompt.

## Administrator Protection changes the UAC boundary

**Assumption:** The classic UAC model still holds: an auto-elevating Microsoft
binary plus a user profile/hive/registry hijack yields silent administrator.

**Signal:** Administrator Protection policy on; signed UIAccess binaries or a user-startable
Highest task present.

**Where:** Windows 11 with the Administrator Protection policy enabled (Microsoft
switched the feature off as of 1 Dec 2025 over a compatibility issue — verify local policy
on the host). With it, auto-elevation is gone and the elevated half is a separate
shadow-admin logon; the `fodhelper`/`eventvwr`/`computerdefaults`/`sdclt` class prompts and
no longer crosses the boundary. What stays a boundary question is silent code execution at
High integrity: a signed UI Access executable (`uiAccess="true"`, in a trusted path) is
started at High integrity without a prompt, and a High-integrity process can hook
(`SetWindowsHookEx`) any shadow-admin process that owns a window, such as a
Highest-run-level task the user may start. The published routes into a UI Access process
(a DLL path taken from `CommonProgramFiles`, a per-user WebView2 loader path) were fixed,
and UI Access processes now run on a filtered shadow-admin token, not as the limited
user: look for a new user-writable input, do not expect the old ones.

**Rights:** Low-privileged local user. **Test:** Enumerate UIAccess executables and demand-startable Highest tasks; inspect the
UIAccess process's user-writable inputs with Process Monitor; on an owned VM only (canary
DLL), record the token, integrity level and session of the process that loads it. A
`TokenLinkedToken` route creating `\Sessions\0\DosDevices\<LUID>` was fixed by update.
**Not it:** A UIAccess binary must be signed and in a trusted location;
a process with no window at all (a message-only window is enough) cannot be hooked
with `SetWindowsHookEx`; classic auto-elevation paths are dead once the policy is on.

## Machine-registered COM class loads your DLL

**Assumption:** A COM class is dangerous only if directly instantiable; a
missing server DLL cannot be abused.

**Signal:** A machine CLSID whose server path is missing under a writable directory, or a
SYSTEM COM service with custom marshaling allowed.

**Where:** Machine CLSID registrations whose `InprocServer32` path is missing and
under a user-writable directory (e.g. `%ProgramData%\<vendor>\...`); a privileged COM
server that allows custom marshaling (does not set `COMGLB_UNMARSHALING_POLICY_STRONG`/
`EOAC_NO_CUSTOM_MARSHAL`) so a caller-supplied object reference makes it unmarshal and load
the DLL. Enumerate with OleViewDotNet/NtObjectManager (`Get-ComDatabase -LoadMode
MachineOnly`; flag missing `InprocServer32` files under writable dirs) and look for a
service-hosted class with custom marshaling allowed and a SYSTEM start.

**Rights:** Low-privileged local user. **Test:** Owned VM: plant a canary DLL at the missing
path (`state-change`), instantiate or
have the privileged host unmarshal your fake object (`IMarshal`/`ICreateObject`). **Proof:**
the canary DLL loaded into the privileged `dllhost.exe`/service, with token and module list.
**Not it:** A missing server in a non-writable directory; a server
running as the same user (`Interactive User`); custom marshaling allowed without a
privileged caller that unmarshals your object. **Siblings:** `TreatAs`/missing-server
hijacks; malformed `IDispatch`/type-library instances across a COM boundary.
