# Local Footprint Recon — Installed-Client Inventory

Scope/ROE: recon on a target-host install is read-only (`rules/core.md` §2); anything that
modifies the host (registry writes, service restarts, installs) is a `state-change` gate.
Work on the pod copy freely. Facts go to the ledger as you learn them (`rules/core.md` §7).

## What to inventory

Map the client's on-disk state before interacting with it:

1. **Install tree** — `Program Files/<vendor>` (Windows), `/usr/lib`/`/opt` (Linux),
   `/Applications/<app>.app` (macOS). Record: binaries and their types (`file`), config
   files, bundled runtimes (Electron version from `chrome://version`-equivalent files or
   the version resource; Java bundled JRE version), DLLs/shared libraries, and *directory
   ACLs* — a user-writable `Program Files` install is already a finding lead
   (`privesc-config.md`).
2. **Per-user state** — `%APPDATA%`/`%LOCALAPPDATA%` (Windows), `~/.config`/`~/.local/share`
   (Linux), `~/Library/Application Support` + `~/Library/Preferences/<bundle-id>.plist`
   (macOS). This is where Electron `userData`, Java prefs, and .NET `IsolatedStorage`
   live — the app's config, local DBs, and cached secrets.
3. **Storage backends** — identify which the app uses, then read them with the matching
   tool (SQLite via `sqlite3`, LevelDB files raw, plist/XML/JSON with standard parsers —
   never a custom format parser, `rules/core.md` §5): SQLite (`app.db`-style), LevelDB
   (`Local Storage/leveldb` in Electron/Chromium), JSON/XML blobs, Windows registry keys
   under `HKCU\Software\<vendor>`, .NET `IsolatedStorage` and DPAPI blobs, Java prefs.
   An `EBWebView` directory is a WebView2 browser profile with cookies and tokens:
   `references/secrets-memory.md` § WebView2 and Electron token stores.
4. **Update channels** — updater binaries/services, scheduled tasks/launchd
   (`schtasks /query`, `ls /etc/cron*`, `launchctl list`-equivalents on macOS plists),
   download URLs in config (HTTP vs HTTPS?), signature verification config flags, and
   whether the update cache is user-writable.
5. **Helper services / auto-start** — Windows services pointing into the install tree,
   run-key/Startup-folder/launchd entries, per-user vs system-wide. Record which run
   elevated; each is a privilege-boundary candidate (`privesc-config.md`).
6. **macOS and Linux sandboxing** — macOS: a sandboxed app keeps its data under
   `~/Library/Containers/<bundle-id>/` and group data under `~/Library/Group Containers/`; read the
   app's entitlements (`codesign -d --entitlements - <app>`; `com.apple.security.app-sandbox`,
   `com.apple.security.cs.disable-library-validation`, `com.apple.security.get-task-allow`, temporary
   exception entitlements) and the hardened-runtime/notarization state (`codesign -dvv <app>`, `spctl --assess --verbose <app>`).
   Linux: Flatpak (`flatpak info --show-permissions <app-id>`) and Snap (`snap connections <name>`) lists show the
   confinement the app really has; an unconfined/`--filesystem=host` app has no sandbox boundary to test.
7. **Local listeners and IPC endpoints** — record the app's listening ports, named pipes, COM classes, XPC/Mach
   services and D-Bus names (`references/ipc-local-services.md` step 1, `references/localhost-services.md` step 1) so the
   IPC and loopback review starts from an inventory, not a guess.

## Where secrets land locally

The same pass collects secret-storage locations for `secrets-memory.md`: DPAPI-encrypted
blobs (Windows, `LocalState`-style JSON with prefixed keys), Electron `safeStorage` /
Chromium `Local State`/`Login Data` files, plaintext configs, licence files, bearer
tokens cached by native clients. Record location + format; values go to
`/workspace/evidence/` files (`rules/core.md` §7/§8).

## Endpoint inventory from the install

Before any runtime capture, pull the static endpoint list from the install: config files
(environment/server URLs), hardcoded hosts in binaries (`strings | grep -iE
'https?://|wss?://'`), Electron `package.json`/JS constants, .NET `appsettings`/embedded
resources. This list is the baseline the runtime capture (`traffic.md`) is diffed against —
an endpoint the app contacts that appears nowhere in the install is a finding lead (a
dynamically-delivered config, a telemetry/tracking channel the client hides).

## Stop/gate criteria

- Read-only inventory of the target host needs no gate; launching the app there or
  anywhere on the target is `state-change` only on the target host — a pod copy runs free.
- A user-writable install dir or service is *recorded* here; demonstrating the hijack is
  `privesc-config.md` work with its own `state-change` gate.
- Inventory complete, nothing user-writable and no local secret storage → say so
  honestly and move on to `references/traffic.md`; don't inventory "for completeness".

## Next steps

- Electron runtime (`resources/app.asar`, bundled Chromium) → `references/electron.md`.
- .NET, Java or native main binaries → `references/decompile.md`.
