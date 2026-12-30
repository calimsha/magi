# Desktop IPC — COM/DCOM, RPC/ALPC, Named Pipes, XPC, D-Bus

Operator-provisioned tools used here: check `command -v busctl`, `command -v gdbus`, `command -v tshark`; on a
Windows test host `Get-Module -ListAvailable OleViewDotNet, NtObjectManager`. If a required tool is missing, hand back
its exact prerequisite; workers do not install it (`rules/core.md` §5). Other branches may continue without claiming
the missing coverage.

Scope/ROE: enumeration (listing endpoints, reading security descriptors, introspection, reading properties) is
read-only. Sending a *state-changing* message to an IPC server on a client host (anything the handler may act on:
write a file, start a process, change a setting) is `state-change` (`rules/core.md` §2) with the revert recorded in
`record_cleanup`; run message tests on the pod copy or an owned VM wherever possible. A bounded argument test is a
few dozen hand-typed messages from the schema, never a rate-driven fuzz (`noise` gate on a live host).

The finding class is **a privileged or differently-trusted process serves a channel that a lower-trust caller can
open, and the handler trusts the message**. Two questions decide every channel: *who can connect* (the channel's
access control) and *who runs the handler* (its identity). Lower-trust caller = another local user, an unprivileged
process of the same user (a sandboxed renderer, a malware-class peer), or a web page (`references/localhost-services.md`).
A channel whose caller and handler are the same user at the same integrity level is not a boundary: record it and move on.

## Step 1 — enumerate channels per OS and pair each with its handler's identity

| Transport | Enumerate (read-only) | Handler identity to record |
|---|---|---|
| Windows named pipe | `[System.IO.Directory]::GetFiles("\\.\pipe\")`; `pipelist`-class; before/after diff while the app starts | service account / elevated integrity of the owner process (`Get-NtNamedPipeFile`-class or Process Explorer handle view) |
| Windows COM (DCOM local server) | `Install-Module OleViewDotNet` (Windows PowerShell 5.x); `Get-ComDatabase -SetCurrentDatabase`, `Get-ComClass`, `Get-ComAppId`, `Show-ComDatabase` for the UI; filter to the vendor's CLSIDs/AppIDs | AppID `RunAs` (Interactive User / SYSTEM / specific), service-hosted (`LocalService=`), launch + access permission SDs |
| Windows RPC / ALPC | `Install-Module NtObjectManager`; `Get-RpcServer <exe-or-dll>` parses interfaces out of the binary; `Get-RpcEndpoint`, `Get-RpcAlpcServer`, `Get-NtAlpcServer` list live endpoints; RpcView (GUI) | process token + the endpoint's registered security callback / `RPC_IF_ALLOW_LOCAL_ONLY` / ALPC port security descriptor |
| macOS XPC / Mach service | `launchctl print system` and `launchctl print gui/$(id -u)`; plists in `/Library/LaunchDaemons`, `/Library/LaunchAgents`; app-bundle `Contents/XPCServices/` and `Contents/Library/LaunchServices/` (privileged helpers installed through `SMJobBless`/`SMAppService`) | root (LaunchDaemon, privileged helper) vs the logged-in user; helper's `SMAuthorizedClients` and its code-signing requirement |
| Linux D-Bus | `busctl --system list`, `busctl --user list`; `busctl introspect <name> <path>` or `gdbus introspect --system --dest <name> --object-path <path>`; `busctl tree <name>`; policy in `/usr/share/dbus-1/system.d/*.conf` and `/etc/dbus-1/system.d/` (who may `send_destination`/`own`); activation files `/usr/share/dbus-1/system-services/` | the unit's `User=`, polkit actions the service checks (`pkaction --verbose`) |
| Unix domain socket / FIFO / shared memory | `ss -xlp`, `lsof -U`; socket file mode and directory in `ls -l` | owner process; `SO_PEERCRED` use in the code |

Completion criterion for the step: a table of every channel of the app, each with *who may connect* and *what
identity serves it*. Channels where connectors and handler share a trust level are marked "no boundary" and dropped.

## Step 2 — read how the server authenticates the caller, from the code first

Open the handler in the decompiled sources (`references/decompile.md`) or the disassembly, and find the one place
that decides "may this caller do this":

- **Named pipe**: `CreateNamedPipe` security attributes (a NULL DACL or `Everyone`/`Users` write grants every local
  user), `PIPE_REJECT_REMOTE_CLIENTS` absent (remote SMB clients reach the pipe), `FILE_FLAG_FIRST_PIPE_INSTANCE` absent
  (a lower-trust process that creates the name first becomes the server — a client-side check is needed), and whether
  the handler calls `ImpersonateNamedPipeClient` before touching files (impersonation then checks the caller; no
  impersonation = the handler's own authority applies to caller-chosen paths).
- **COM**: AppID `LaunchPermission`/`AccessPermission`; the server's `CoInitializeSecurity` flags and authentication
  level (DCOM hardening raised activation authentication to packet-integrity for remote activation, enforced by default
  since March 2023: read the target build's state before claiming remote reachability); per-method
  `CoImpersonateClient`/`CoGetCallContext` checks. A machine CLSID whose `InprocServer32`
  file is missing under a user-writable directory, or a privileged server that allows
  custom marshaling, is a load-from-caller path —
  `skill_ref('windows-host-methodology', 'windows-privileged-components')`.
- **RPC/ALPC**: `RpcServerRegisterIf2`/`RpcServerRegisterIfEx` with a security callback, `RPC_IF_ALLOW_LOCAL_ONLY`,
  `RpcServerRegisterAuthInfo`; ALPC port security descriptor, and whether the server reads the caller's security message attributes or calls `NtAlpcImpersonateClientOfPort` before acting.
- **XPC**: `-[NSXPCListenerDelegate listener:shouldAcceptNewConnection:]` returning `YES` unconditionally; a
  `xpc_connection_set_peer_code_signing_requirement`; macOS 12/13+) versus a pid-based or bundle-id string check. A check on the *PID* races
  (PID reuse); the audit token is the stable identity.
- **D-Bus**: bus policy `<allow send_destination=...>` for `context="default"` (anyone) versus a user/group; inside the
  service, a polkit `CheckAuthorization` against the caller's *system bus name* subject (a check against a process id
  subject has the same TOCTOU class as the XPC pid check); methods that take paths, command lines or URLs.
- **Unix socket**: `SO_PEERCRED` uid check present, socket directory and mode.

No authentication decision found in the handler = the channel is open to every connector; record it as the
hypothesis to confirm in Step 3, not yet as a finding.

## Step 3 — prove reachability and impact with controls

1. **Positive control**: the vendor client (or one captured legitimate message) gets a normal answer. A channel you
   cannot talk to at all, even legitimately, is a protocol-decode job first (`tshark` on loopback for TCP, `busctl monitor
   <name>` / `dbus-monitor --system` for D-Bus, procmon-class pipe/ALPC trace, `references/decompile.md` for the grammar).
2. **Boundary control** — the lower-trust caller: a second non-admin local account, or a process at lower integrity
   (Windows: a low-integrity or AppContainer token; macOS: a differently signed binary; Linux: a different uid).
   Same message as the positive control. *Accepted* = the boundary is open; *refused* = the control works: record it
   and stop that channel.
3. **Argument test on the first handler that touches the OS** — a small typed set of messages, one per risk class,
   each with its expected-safe twin:

   | Handler parameter | Probe (owned fixture path/canary, never a real target file) | Finding signal |
   |---|---|---|
   | file path (read/write/delete/copy) | a path in a directory the caller cannot normally write, `..\` traversal, a junction/symlink the caller controls, a UNC/network path | file access or creation under the handler's identity |
   | executable/command line | a benign canary program the caller owns, then a path containing spaces and an argument-injection suffix | the canary runs as the handler's identity |
   | URL / host | a loopback listener on the pod | the handler fetches it, carrying its credentials or running as SYSTEM (SSRF-class, local) |
   | registry key / config store | a canary value under a key the caller cannot write | write lands |
   | object reference / id | another user's id | cross-user object access |

   Proof is one canary landing (file created, process started and `whoami`/token recorded), not a payload. On a
   client host this is the `state-change` step; record the canary's removal.
4. **Mitigation controls** (Windows): impersonation level actually applied — read the token of the thread handling
   the request, not the process token; whether a *client* that connects to a well-known pipe name verifies the server
   (a lower-trust squatter on that name makes the client send credentials/commands to an attacker; test only on an owned VM).

Completion criterion per channel: one of *refused for lower-trust caller (control works)*, *accepted, no impact found
with the typed probes (record the probes run)*, or *accepted and a canary landed under the handler's identity* — each
with the trace or message transcript as evidence.

## WebView2 host objects

**Assumption:** only the application's own pages call the native object it exposes to its WebView2.
**Signal:** `AddHostObjectToScript` in the decompiled host, with a class that touches files, processes or tokens, or a generic bridge.
**Where:** Windows applications that embed WebView2. The call on the main view takes no list of origins: whatever document is loaded there gets the object. The call on a frame takes one (`AddHostObjectToScriptWithOrigins` in C++).
**Test:** static first: list each object's name and methods, the origins given for frames, the check in `NavigationStarting`, and whether `RemoveHostObjectFromScript` runs before another site loads. Then find a way to load a page of yours in the view: a link, a redirect, a deep link, stored content, XSS in a bundled page. On your own copy of the application, call one method that only reads, from that page:

```js
await chrome.webview.hostObjects.<name>.<ReadOnlyMethod>()
```

**Proof:** the method's native result, returned to a page of an origin the vendor does not control.
**Not it:** `hostObjects.<name>` being an object: it is a proxy, made for any name, and only an awaited result counts; a call from DevTools on the vendor's own page.
**Siblings:** `window.chrome.webview.postMessage` with a `WebMessageReceived` handler that does not read `Source`; an elevated host, where the same call is an escalation. To add a debugging port to a non-elevated one, set `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=<port>`; an elevated host ignores the variable and HKCU policy, and reads HKLM. Electron preload: `references/electron.md`.

## Negative controls and false positives

- A pipe/COM class/D-Bus name reachable by *you as admin* proves nothing; the test caller is the unprivileged one.
- Introspection that lists methods does not show that calls are authorised: call one harmless read-only method as the
  lower-trust caller and record the actual error (`AccessDenied`/polkit prompt versus a result).
- A polkit-guarded D-Bus method that returns `org.freedesktop.PolicyKit1.Error.NotAuthorized` for the caller is the control working.
- A COM class you can instantiate but whose server runs as *you* (`Interactive User`, same user) is not a boundary.
- On macOS, a privileged helper that checks the peer's code-signing requirement is the control working; a helper
  whose requirement string is only an identifier prefix (no team ID/anchor) is the finding.

## Evidence and cleanup

Keep, per finding, under `/workspace/evidence/`: the channel table row, the handler code excerpt that decides access
(file:line), the exact positive/boundary/probe transcripts, and the token or `whoami` proof from the handler side. Record
and remove any canary file, registry value or process the probe created (`record_cleanup`). An exploit-grade primitive
beyond the canary stays unbuilt; the finding is the open boundary plus the class of what the handler does with input.

## Next steps

- A path/command handler on an elevated service that you can reach → `references/privesc-config.md` for the privesc
  framing and the gate/revert discipline; host-level continuation → `skill_ref('windows-host-methodology', 'windows-privesc')`.
- The service is a loopback TCP/HTTP/WebSocket endpoint rather than OS IPC → `references/localhost-services.md`.
- The handler is native code with a memory-safety smell in the parser → `skill_ref('binary-methodology', 'fuzzing-crash-triage')`.
- Electron `ipcMain` channels (renderer-to-main, same process family) → `references/electron.md`.
- Authenticated client commands whose *server* must re-check → API testing via `web-api`.
