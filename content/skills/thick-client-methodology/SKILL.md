---
name: thick-client-methodology
description: "An installed desktop application or kiosk: Electron, .NET and Java decompilation, local IPC and loopback services, traffic and pinning, stored secrets. Covers installed-footprint recon (binaries, config, local storage, registry/plist/dotfiles, update channels), traffic interception for proxy-aware and non-HTTP protocols (cert pinning bypass), Electron app review (asar extraction, nodeIntegration/contextIsolation/sandbox flags, preload scripts, IPC handlers, shell.openExternal, protocol handlers, remote debugging, outdated Chromium), .NET/Java decompilation (ILSpy-class, jadx/CFR-class, if installed), local privilege escalation (writable install dirs, DLL search order hijacking, insecure services), local IPC and loopback services (COM/DCOM, RPC/ALPC, named pipes, XPC, D-Bus, localhost HTTP/WebSocket, DNS rebinding, native messaging), credential/secret storage in local stores, client-side auth and licence checks, memory inspection of running processes. Use when the target is…"
cwe: [CWE-269, CWE-295, CWE-312, CWE-352, CWE-427, CWE-798]
---

# Thick Client Methodology — Desktop Application Testing

Operator-provisioned tools used here: check `command -v ilspycmd`, `command -v dotnet-ildasm`, `command -v monodis`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

**Routing**: this skill owns the *installed desktop application*. The app's server-side
API, once identified, is a web surface — `web-api` / `web-methodology`. Memory-corruption/packer
work on its binaries is `binary-methodology`; decompile, don't disassemble, until you must. Driving the GUI
itself runs on the harness display lane (`rules/core.md` §5b).

Drive the app via the pod display (`gui_screenshot`/`gui_click`/`gui_type`/`gui_key`, `rules/core.md` §5b). The app runs on the pod (installer in `/workspace`) or on a target the engagement provides — say which before acting.

## Triage order

1. **Inventory the installed footprint** before touching the app
   (`references/recon-local.md`): install dir, per-user config, local storage backends,
   registry/plist/dotfiles, helper/updater services. Everything the app persists locally
   is in this map.
2. **Traffic first, code second** (`references/traffic.md`): what hosts/protocols does it
   talk to? Proxy-aware HTTP(S) goes through the pod proxy; non-HTTP and pinned traffic
   needs the reference's strategies, pinned desktop TLS stacks in `references/desktop-pinning.md`.
   The endpoint inventory decides what code to read.
3. **Read the code you can** (`references/decompile.md`): Electron → extract and read JS
   (`references/electron.md`); .NET/Java → decompile if the tool is installed
   (`command -v`); native → strings/imports only, escalate to `binary-methodology`.
4. **Local privilege and config attacks** (`references/privesc-config.md`): writable install
   dir, DLL search order, services, auto-start persistence — the classic
   thick-client finding class. Then the **local IPC and loopback surface**: OS channels (COM/DCOM,
   RPC/ALPC, named pipes, XPC, D-Bus) in `references/ipc-local-services.md`, and loopback
   HTTP/WebSocket servers, DNS rebinding and browser-to-desktop bridges in
   `references/localhost-services.md` — a pre-auth desktop RCE or privilege boundary usually lives here.
5. **Kiosk and self-service shells** (`references/kiosk-breakout.md`): when the target
   is a locked-down fullscreen kiosk, its breakout classes, forcing error states through
   the device/management plane, and the kiosk-specific cleanup ledger.
6. **Dynamic confirmation** — drive the app on the pod display (`rules/core.md` §5b),
   watching the interception stream in parallel. Every static hypothesis gets one dynamic
   confirmation before it is a finding.
7. **Secrets and client-side checks** (`references/secrets-memory.md`): local credential
   storage, licence/auth checks enforced client-side, memory inspection of the live
   process. On a kiosk target, the kiosk reference (`references/kiosk-breakout.md`)
   replaces this triage order: its flow is back-end-first, not footprint-first.

## Using the references

| Area | Reference |
|---|---|
| Footprint inventory: install/config/storage locations per OS, update channels, helper services, auto-start | `references/recon-local.md` |
| What the app talks to, or traffic missing from the proxy (proxy-unaware, HTTP/3, gRPC, raw TCP): interception, endpoint inventory | `references/traffic.md` |
| `resources/app.asar` in the install: extraction, fuses and ASAR integrity, nodeIntegration/contextIsolation/sandbox, preload and IPC review, shell.openExternal, protocol handlers, remote debugging | `references/electron.md` |
| .NET assemblies or JARs: decompilation workflow (if tools installed), native triage hand-off | `references/decompile.md` |
| Local privilege: writable install dirs, DLL search order, insecure services, auto-start, update channels | `references/privesc-config.md` |
| OS IPC channels (COM/DCOM, RPC/ALPC, named pipes, XPC, D-Bus) and WebView2 host objects: enumerate, caller-authentication review, boundary and argument tests | `references/ipc-local-services.md` |
| A port the app opens on 127.0.0.1 (HTTP/WebSocket/JSON-RPC), a native-messaging host or URL scheme: Origin/Host-header matrix, cross-site WebSocket, DNS rebinding | `references/localhost-services.md` |
| The app refuses the proxy's CA: pinning and trust stores of Electron, Java, .NET, native OpenSSL/Schannel/SecureTransport, SSLKEYLOGFILE | `references/desktop-pinning.md` |
| Runtime unknown (Tauri included): fingerprint table, OWASP Thick Client Top 10 map, macOS/Linux footprint pointers | `references/runtime-owasp-map.md` |
| Credential/licence storage, WebView2/Electron token stores, client-side checks, process memory inspection | `references/secrets-memory.md` |
| Kiosk and self-service shells: lockdown-profile recon, breakout classes, peripheral/management-plane error forcing, post-breakout hand-off, cleanup | `references/kiosk-breakout.md` |

- **Auth on the endpoint is still server work.** A client-side auth bypass that the
  server also enforces is a UI bug, not a finding; confirm the server actually skips the
  check (route the API testing through `web-api`/`web-methodology` skills) before writing
  it up.
- **The local attack surface:** anything a local non-admin user (or a web page) can
  reach or rewrite that elevated or higher-trust code later loads, executes or obeys —
  mostly `references/privesc-config.md`, `references/ipc-local-services.md` and
  `references/localhost-services.md`. Enumeration is read-only; *demonstrating* the
  hijack (dropping a payload DLL, changing a service, sending a state-changing IPC
  message) is a `state-change` gate item on the target machine (`rules/core.md` §2).
- **Secrets are evidence files** (`rules/core.md` §7/§8): a recovered token from local
  storage or process memory goes to `/workspace/evidence/`, recorded with `record_cred`
  referencing the file — never as a literal in notes. Reusing it against the app's server
  is `cred-use`.
- **Updates are code-execution paths.** An insecure update channel (unsigned package,
  HTTP download, writable cache) is a finding of its own; testing an actual update
  install on the target is `state-change` (`rules/core.md` §2).
- **An installed app is a live target's asset.** Anything that changes the target host
  (installing, patching, registry writes, service restarts) needs its gate; the
  pod copy is free.
- **Long decompiles and captures are jobs** (`rules/core.md` §4): `job_start`, output to a file, read slices.

Fingerprint the runtime first (`file`, the install tree, imports): it picks the reading lane, and every OWASP Thick Client Top 10 category (TC1–TC10) maps to a reference; report a category you did not test as untested. Table and mapping: `skill_ref('thick-client-methodology', 'runtime-owasp-map')`.

## Tools

Electron: operator-provisioned `asar` (check `command -v asar`), a browser devtools instance,
`ripgrep` over the extracted JS. Decompilation: ILSpy-class (Windows) or `ilspycmd`/
`dotnet-ildasm`, `monodis` (if installed — check `command -v`); jadx/CFR-class for
Java (if installed). Native triage: `file`, `strings`, `objdump`/`readelf`. Traffic:
Burp/ZAP on the pod, `mitmproxy` (if installed), `tcpdump`/`tshark` for non-HTTP and
protocol identification. IPC: `busctl`/`gdbus` (Linux D-Bus), `ss`/`lsof` (listeners),
OleViewDotNet and NtObjectManager PowerShell modules on a Windows test host, `launchctl` on macOS.
Storage: SQLite clients, `jq`, plist/YAML parsers, registry
hives via `reg.exe`/`reglookup`-class tools. Memory: `strings`/`grep` on process dumps —
never hand-roll a parser for a format a tool already reads (`rules/core.md` §5). A
missing tool is a stop-and-surface, not a build-it-yourself.

## Next steps

The API the client speaks → `web-api` (recon of its endpoints from captured traffic) and
the matching `web-*` technique skills; web-app-flavoured update/HMI servers →
`web-methodology` index. Native binaries needing real reversing (packers, custom crypto,
memory corruption) → `binary-methodology` (`skill_ref('binary-methodology', 'static-analysis')`).
A Windows host the client runs on, once you have a foothold → `skill_load('windows-host-methodology')`.
Firmware-like embedded clients (kiosk boxes, POS
terminals) share the unpacking workflow: `skill_ref('binary-methodology', 'firmware')`.
A loopback or IPC handler that is native code with a parser memory-safety smell →
`skill_ref('binary-methodology', 'fuzzing-crash-triage')`.
On a Mac, a privileged helper, an `.app` with loose entitlements or a sandboxed app →
`skill_ref('macos-methodology', 'code-signing-xpc')`; an app holding privacy grants →
`skill_ref('macos-methodology', 'tcc-privacy')`.
