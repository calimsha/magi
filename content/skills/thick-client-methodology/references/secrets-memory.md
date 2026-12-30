# Client-Side Secrets, Auth & Licence Checks, Memory Inspection

Scope/ROE: recovered values are evidence files (`rules/core.md` §7/§8) — `/workspace/evidence/`
plus a `record_cred` referencing the file; control-plane text carries the reference, never the
value. Reusing a recovered credential against the app's server is `cred-use` (`rules/core.md`
§2). Memory dumps of the app on the *target* host require a process-access step that is
`state-change` there; on the pod copy it's free.

## Local secret storage

What each storage promise actually gives you:

- **Windows DPAPI blobs** (prefixed `dpapi` data in `LocalState`-style JSON, `IsolatedStorage`):
  encrypted per-user; recoverable in the user's session or via a foothold on the host
  (`skill_ref('windows-host-methodology', 'windows-cred-stores')`; for a whole domain,
  `skill_ref('ad-methodology', 'credential-access-dpapi-lsass')`). A DPAPI blob handed to a
  non-elevated local user is "safe by construction" — note when the app *intended*
  per-user protection but the secret is admin-level (service account creds in a
  per-user store = finding).
- **Electron `safeStorage`** / Chromium `Local State`/`Login Data`: DPAPI/Keychain-
  backed on the respective OS (Electron calls the OS facility) — same assessment as
  DPAPI; the Keychain (macOS) variant has its own protection model (an app can be
  granted keychain access without a user prompt depending on signing config — note the
  config you observe). For an installed Chrome/Edge profile check `Local State`
  `os_crypt.app_bound_encrypted_key` first: where present, blobs prefixed `v20` (cookies
  first; read each blob's prefix) are App-Bound and a user-key or copied-profile DPAPI
  decrypt fails — that error is not a dead end; it takes SYSTEM on the live host or code
  inside the browser process (`state-change` if it needs injection):
  `skill_ref('windows-host-methodology', 'windows-cred-stores')`.
- **Plaintext** configs, SQLite rows, JSON blobs, registry values — the most common
  finding of the pass; grep the inventory from `recon-local.md` for
  `pass|token|secret|key|license|bearer|api[_-]?key`.
- **Licence files** — record the format and any signature/entropy signal; a licence file
  the app accepts that a user can forge is the licence-check finding below.

## Client-side auth and licence checks

The assessment question for every check enforced only in the client: *does the server
enforce it too?* From decompiled/JS code (`decompile.md`, `electron.md`), locate the check
and read the trust flow:

- **Licence/validation logic in the binary** (registry read + comparison, signed-file
  check, phoned-home activation): document the algorithm, but a *client-side bypass*
  (patched comparison, forged licence file, clock rollback on the activation window) is
  only a finding under the engagement's rules (on a client's app: a licence-bypass
  demonstration may be out of scope or explicitly in — check the ROE before
  demonstrating; record the analysis either way). Server-side re-validation kills the
  bypass class.
- **Feature gating / entitlement checks in the client** where the server never re-checks:
  the *server's* missing check is the real finding — pivot to `web-api`/`web-business-logic`
  to confirm the server accepts the unauthorized state.
- **Auth-flow weakness in the client**: token storage in plaintext local state (above),
  tokens without expiry/audience enforcement (server's job — confirm server-side),
  session cookies the client hands to a local webview with `file://` access (bridge into
  `electron.md`'s flag matrix).

## WebView2 and Electron token stores

**Assumption:** the tokens of a desktop application need administrator rights to read.
**Signal:** `msedgewebview2.exe` processes whose command line carries `--webview-exe-name=<app>.exe` and `--user-data-dir=…\EBWebView`; for Electron, a `Local State` file in `%APPDATA%\<app>`.
**Where:** the profile: `Local State`, `Default\Network\Cookies`, `Default\Local Storage\leveldb` (Electron: no `Default\`). In memory, the child with `--utility-sub-type=network.mojom.NetworkService` holds cookies; local and session storage are in the one with `storage.mojom.StorageService` (WebView2) or in the main process (Electron).
**Test:** as the user, read-only: `Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" | Select-Object ProcessId,CommandLine`, then list the profile. Copy LevelDB and search it for `eyJ` before touching memory. Cookies: read each blob's prefix (§ Local secret storage). A dump of the one process is `state-change` on the target; use a test account and delete the dump.
**Proof:** a token whose `aud` and `exp` still fit, accepted by its own API (`cred-use`).
**Not it:** an expired token; one the service refuses from another device; an ID token, which opens no API.
**Siblings:** the Windows sign-in broker, asked for a fresh cookie from the same session: `skill_ref('cloud-azure-methodology', 'endpoint-tokens-prt')`.

## Memory inspection

For secrets that never touch disk (tokens minted at runtime, licence keys in memory,
session material):

- **Pod copy**: dump the process and grep (`strings`/`grep` on the dump — or `gdb`/core
  dumps per `binary-methodology`'s dynamic reference
  `skill_ref('binary-methodology', 'dynamic-analysis')`); look for token shapes
  (`eyJ`-prefix JWTs, `Bearer ` headers, long base64/hex runs), licence-key patterns,
  connection strings. Structure the search: known token formats from captured traffic
  (`traffic.md`) give exact signatures to search for.
- **Target host**: memory access is a live-forensic action; behind its `state-change`
  gate, minimize scope (the single process, not a full memory image) unless the
  engagement explicitly asks for the image.
- **Assessment**: a secret in process memory is expected for a running session; the
  *finding* is where it's recoverable *out of context* — an
  unencrypted process dump surviving logout, a shared machine user reading another
  user's process, or a crash dump/minidump the app leaves on
  disk. Check the crash-dump path before concluding.

## Stop/gate criteria

- Storage pass clean (all secrets in DPAPI/Keychain-backed stores, no plaintext) →
  record the control as working; don't keep hunting "to be thorough".
- A client-side check with server-side re-validation → the control works; record and
  move on (§ the stop rule in `rules/core.md` §9).
- Recovered credential + confirmed valid on the app's API → the finding; further use of
  the credential is `cred-use`.

## Next steps

- Credential valid for the app's own HTTP/API service (`cred-use` approved) →
  `skill_ref('web-api', 'recon')` with the `record_cred` reference.
- Credential for another service (database, host, domain account) → `record_cred` naming that
  service in `suspected_on`; routing follows the service, not `web-api`.
