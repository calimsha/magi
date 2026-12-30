# Thick Client — Runtime Fingerprint and OWASP Thick Client Top 10 Map

## Runtime fingerprint and OWASP Thick Client Top 10 map

Fingerprint the runtime first (`file`, the install tree, imports) — it picks the reading lane:

| Runtime | Tell | Lane |
|---|---|---|
| Electron | `resources/app.asar`, `electron.exe`/`Electron Framework` | `references/electron.md`; pinning: `references/desktop-pinning.md` |
| Tauri | Rust binary + system WebView (WebView2/WKWebView/WebKitGTK), `tauri.conf.json` / capability files, `invoke` commands | the invoke command handlers are the IPC surface (the `ipcMain` analogue): native Rust → `skill_ref('binary-methodology', 'static-analysis')`; frontend assets are readable JS |
| .NET (WPF/WinForms/MAUI) | managed PE, `.dll` with CLR header | `references/decompile.md`; callback patching in `references/desktop-pinning.md` |
| Java (Swing/JavaFX, `jpackage`/`jlink` bundles) | bundled `runtime/` JRE, `.jar` | `references/decompile.md`; the bundled JRE's own `cacerts` |
| Flutter desktop | `libapp.so`/`app.so`, `flutter_windows.dll`, Dart snapshot | proxy-blind, own TLS stack: network-layer redirection; Dart code is native-side work (`skill_ref('binary-methodology', 'static-analysis')`) |
| Qt / native C++ | Qt DLLs/`.so`, no managed metadata | `references/ipc-local-services.md` and `references/localhost-services.md` apply unchanged; code via `binary-methodology` |

macOS and Linux footprints, sandbox containers and entitlements are inventoried in `references/recon-local.md` (items 2 and 6),
and their IPC rows (XPC, D-Bus) are in `references/ipc-local-services.md`. The `codesign`/`spctl` reads need a Mac; without
one, state that the hardened-runtime and notarization part is untested.

Where each OWASP Thick Client Top 10 category lands: TC1/TC4 (client-side trust, server authorization) — the server
re-enforcement rule in `references/secrets-memory.md` § "Client-side auth and licence checks" plus the IPC argument tests; TC2/TC3 (authentication, session) — token storage in
`references/secrets-memory.md` and the embedded-OAuth loopback redirect listener in `references/localhost-services.md`; TC5 (storage) —
`references/recon-local.md` and `references/secrets-memory.md`; TC6 (traffic) — `references/traffic.md`, `references/desktop-pinning.md`;
TC7 (error handling and logging) — crash dumps, verbose logs and debug builds found in the footprint inventory; TC8 (cryptography)
— decompile-pass findings, `references/secrets-memory.md`; TC9 (decompilation) — `references/decompile.md`; TC10
(tampering) — licence/integrity checks in `references/secrets-memory.md` and the unsigned-update finding. Report a category you did not test as untested.
