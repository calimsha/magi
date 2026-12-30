# Electron Application Review — Asar, Flags, IPC, Protocol Handlers

Scope/ROE: offline artifact work unless stated — extract and read on the pod copy; the
target-host install is read-only until a gate says otherwise. Electron-specific live
checks (launching with flags) run on the pod copy.

## Extract the app

An Electron app ships its JS in an `app.asar` archive inside `resources/`:

```bash
/opt/tools/triliumnext/node_modules/.bin/asar extract resources/app.asar extracted/
# or list without extracting
/opt/tools/triliumnext/node_modules/.bin/asar list resources/app.asar
```

If `resources/app` exists unpacked, read it directly. First read: `package.json`
(main entry, dependencies and their versions — a dependency with a known advisory is a
finding lead to verify, not quote blind), then the main-process entry file, then
`preload.js` scripts, then renderer JS bundles.

## The flag matrix (decides the whole engagement)

Search the extracted tree for the window-creation call (`new BrowserWindow`) and read
its webPreferences:

| Flag | When present |
|---|---|
| `nodeIntegration: true` | Renderer JS gets `require`/Node APIs — XSS or any renderer code-exec becomes full Node execution; with remote content loaded, Critical |
| `contextIsolation: false` (or absent on an old Electron) | Renderer can reach prototype/poison the preload bridge even when nodeIntegration is off |
| `sandbox: false` | Renderer runs unsandboxed OS-process privileges |
| `webSecurity: false` | Same-origin policy disabled — fetch file:// cross-origin, CORS-bypass by construction |
| `allowRunningInsecureContent: true` | Mixed content allowed on an https:// page |

`nodeIntegration: false` + `contextIsolation: true` + sandboxed is the secure baseline;
for any deviation, record the feature that needs it: it names the reachable sink.

## Fuses and ASAR integrity

**Assumption:** a signed Electron application runs only the JavaScript its vendor shipped.
**Signal:** the fuses are at their defaults: `RunAsNode`, `EnableNodeOptionsEnvironmentVariable` and `EnableNodeCliInspectArguments` on; `EnableEmbeddedAsarIntegrityValidation`, `OnlyLoadAppFromAsar` and `EnableCookieEncryption` off.
**Where:** Windows and macOS builds; the signature covers the executable, and on Windows not `resources/`.
**Test:** on the pod copy, `npx @electron/fuses read --app <path>` (operator-provisioned Node), then one check per open fuse:

```bash
ELECTRON_RUN_AS_NODE=1 <app> -e 'console.log(process.version)'   # RunAsNode: prints a Node version, opens no window
<app> --inspect=127.0.0.1:9229                                    # NodeCliInspect: "Debugger listening" and the main process answers
```

`NODE_OPTIONS` alone proves nothing: a packaged application refuses almost every option in it. For the files, change one string of `app.asar` and start; then put the original back, move it aside and place an unpacked `resources/app` directory instead, which Electron loads when `app.asar` is absent unless `OnlyLoadAppFromAsar` is on. Also change a file under `app.asar.unpacked`: test whether anything checks it.
**Proof:** your canary line runs in the signed process. On the target, who can write there decides the impact: `icacls` or `ls -l` on `resources/` as the lower-privileged user, read-only; replacing a file there is `state-change`, with the original kept and restored.
**Not it:** a directory only you can write, for your own user: that is persistence or an allow-list bypass (`skill_ref('windows-host-methodology', 'windows-evasion-policy')`), not privilege escalation. An application that exits after the change has the check on.
**Siblings:** on macOS a host with these fuses open lends its privacy permissions: `skill_ref('macos-methodology', 'tcc-privacy')`; with cookie encryption off, the `Cookies` database is plain SQLite.

## Preload and IPC review

- The preload script is the intended bridge: list every `contextBridge.exposeInMainWorld`
  key and every `ipcRenderer.send/invoke` channel it wraps. Each exposed function is a
  renderer-reachable capability — check its main-process handler for argument validation.
- Main-process side: `ipcMain.on('channel', …)` / `ipcMain.handle` — the handler runs with
  full Node privileges. An unvalidated `shell`/`fs`/`child_process` reachable from the
  renderer is the classic Electron RCE chain.
- `webContents` misuse: `executeJavaScript` on remote-influenced strings,
  `setWindowOpenHandler` returning `allow`, `will-attach-webview` without restriction.

## shell.openExternal and protocol handlers

- `shell.openExternal(url)` in a handler that passes renderer-controlled strings:
  Windows resolves `file://` and custom-scheme URIs through the OS shell — a
  renderer-influenced `openExternal` is direct execution of a registered handler.
- Custom protocol handlers (`app.setAsDefaultProtocolClient`, `registerFileProtocol`/`registerSchemesAsPrivileged`)
  plus deep links (`windows:`-style `mailto:`-style URLs the OS routes to the app): test
  argument injection into the handler — the OS appends the URL; a handler that shells out
  with it is injectable.
- `webRequest`/session permission handlers that auto-grant (`media`, `geolocation`,
  notifications, `openExternal` permission callbacks returning `true`).

## Devtools and remote debugging

- Left-in devtools (`openDevTools()` in shipped code, F12/Ctrl+Shift+I enabled in the
  packaged build) — a finding lead (info disclosure) and a *test enabler*: renderer state
  is directly readable.
- `--remote-debugging-port=<port>` at launch exposes the CDP endpoint (localhost): full
  DOM/JS/console access on the pod copy without touching code. On a target host this is
  `state-change`.
- Old Electron without a `--inspect`-block flag set in the packaged main process: the
  presence of the switch in a shipped launcher script is a finding.

## Outdated Chromium (assess, don't cite blind)

Electron bundles Chromium; the version is in the extracted tree (`package.json`
dependency, or the `Electron` version resource). Map it
to the Chromium family version and assess reachability: renderer-side n-day matters
only where the app loads remote content. State the version, the loading model, and the exposure conclusion;
verify a CVE applies to that exact Chromium version before quoting it.

## Gate pointers

Everything here is offline/pod work except: launching the app on the *target* host,
enabling remote debugging on the target, or modifying its files — each is `state-change`
(`rules/core.md` §2). Renderer-side payload testing runs on the pod copy.

## Next steps

- Hosts, URLs and token shapes found in the main/renderer JS → `references/traffic.md` (diff
  against the capture), then `skill_ref('web-api', 'recon')` for the endpoint inventory.
- User-scope install that registers an elevated service, updater or auto-start →
  `references/privesc-config.md`.
- Secrets in `userData`/`safeStorage`, or a licence/auth check enforced in the JS →
  `references/secrets-memory.md`.
- A native `.node` addon or bundled binary holding the logic → `references/decompile.md`
  (native triage lane).
- Exact Electron/Chromium or dependency version needing an advisory check → a handler gives its
  `cve` helper (skill `cve-research`) the product, version and the file it came from; other roles
  hand the fingerprint back. Reachability stays the assessment above.
- Loopback servers the app opens (HTTP/WebSocket/CDP) and what a web page can do to them → `references/localhost-services.md`; pinning and
  fuse state before editing the asar → `references/desktop-pinning.md`.
