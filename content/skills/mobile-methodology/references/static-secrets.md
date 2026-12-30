# Static Secrets, Crypto & Storage (Android + iOS)

Scope/ROE: artifact work in `/workspace` is free. Every recovered value is an evidence
file (`rules/core.md` §7/§8) — `/workspace/evidence/` + `record_cred` referencing the file;
notes carry the reference. Tools "if installed" — verify before planning (`rules/core.md`
§5).

## Hardcoded secrets pass (both platforms)

Grep the decompiled/extracted tree (`jadx-out/`, `apktool-out/`, IPA payload) with
pattern families, then triage each hit — a hit is a *lead* until confirmed live:

```bash
rg -n -i "api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|aws_|Bearer " jadx-out/ | head -50
# shape-based (high-signal patterns found in mobile apps):
rg -n "AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.|AKIA[0-9A-Z]{16}" jadx-out/
rg -n "firebaseio\.com|\.firebaseapp\.com|storage\.googleapis\.com" apktool-out/res jadx-out/
```

Triage per hit:

| Hit | Assessment |
|---|---|
| Cloud API key (Firebase/GCP-shaped) | Cloud-backend finding, not app-only: `skill_ref('cloud-gcp-methodology', 'firebase-dataml')` — this skill's job ends at extraction; the cloud skill tests what the key reaches |
| Backend bearer/JWT | Backend finding via `web-api`/`web-auth` — is it a *provisioned test credential* (fine to use) or *hardcoded in the shipped binary* (a finding: every user ships it)? |
| Crypto key material (`SecretKeySpec`/`IvParameterSpec` literals, hardcoded IVs) | MASVS-CRYPTO: hardcoded symmetric key = finding; hardcoded IV + CBC = finding lead (verify mode at the `Cipher` call) |
| Signing/validation keys (licence checks, HMAC keys) | Record for the client-side-check assessment below |

Mobile-specific location sweep (not just code): `assets/`/`res/raw/` (Android) and app-
bundle resources (iOS) for embedded certs/keys, config JSONs, `.pem`/`.p12`/`.jks`/
keystore files, Google `services.json`-style config files.

## MobSF triage (if installed — a lead generator, not a verdict)

Exegol's `mobsf` is a zsh alias; run the launcher as a job after `test -x /opt/tools/MobSF/venv/bin/mobsf` (`rules/core.md` §4, §5). Get the port first with `listener_request(purpose="http")` and use it as `<port>` throughout (never a default such as 8000): `/opt/tools/MobSF/venv/bin/mobsf 127.0.0.1:<port>` (host:port argument), then drive it through the REST API
(the running instance's `/api_docs` page lists the exact parameters and shows the REST API key, which is also printed at start-up):

```bash
KEY=<rest-api-key>
curl -s -H "Authorization: $KEY" -F 'file=@app.apk' http://127.0.0.1:<port>/api/v1/upload          # returns hash, scan_type, file_name
curl -s -H "Authorization: $KEY" -d 'scan_type=apk&file_name=app.apk&hash=<hash>' http://127.0.0.1:<port>/api/v1/scan
curl -s -H "Authorization: $KEY" -d 'hash=<hash>' http://127.0.0.1:<port>/api/v1/report_json -o /workspace/recon/mobsf-report.json
```

Read the JSON with `jq` (manifest findings, hardcoded-secret hits, tracker list, network security findings, binary protections). Each MobSF finding is a lead that goes back through this file's confirmation rules: open the cited source location in `jadx-out/`, reproduce
dynamically, and record the control. Scanner output that no one confirmed is not reported. The tracker and permission lists feed the MASVS-PRIVACY inventory (`references/masvs-auth-privacy-code.md`).

## Crypto review (MASVS-CRYPTO)

- `Cipher.getInstance("AES")` without explicit mode/padding → provider-default
  (ECB on many Android providers) — finding.
- ECB anywhere (explicit `"AES/ECB/…"`, `ECB` in constructed transforms), hardcoded IVs,
  `static` IV fields reused across messages.
- Custom/rolled crypto ("proprietary" XOR/obfuscation presented as encryption) —
  decompile and document the algorithm; a fixed-key obfuscation is a finding when it
  protects secrets in transit or storage.
- Key storage: keys in code/config (above) vs Android Keystore / iOS Keychain /
  Secure Enclave — record which per secret class. Keystore keys (hardware-backed) are
  the control *working*; don't hunt further.
- Randomness: `Random`/`Math.random` (non-CSPRNG) for tokens, session IDs, IVs,
  reset codes — finding when the value is security-relevant; `SecureRandom`/SecRandom
  is the control working.

## Storage review (MASVS-STORAGE)

Static map (what *would* be stored, from code), confirmed dynamically when a device is
available (`references/android-dynamic-platform-resilience.md` step 5 / `references/ios-dynamic.md`):

- Android: `SharedPreferences` (plaintext XML), SQLite (`getWritableDatabase` rows),
  external storage (`getExternalFilesDir`/`WRITE_EXTERNAL_STORAGE` — world-readable on
  legacy installs; scoped-storage notes apply to modern Android — say which storage
  model the app targets, from `targetSdkVersion` in the manifest), caches, `WebView`
  cookie/form stores.
- iOS: `NSUserDefaults` plists, app-container files, CoreData/SQLite, cached URL
  responses (`URLCache` — response caching of sensitive API data is a finding lead),
  screenshots of the app's sensitive views saved by the OS to the camera-roll-like
  container (the container snapshot taken on backgrounding — check the app's
  `UIApplicationDelegate` handling).
- The assessment question per stored secret: is it (a) sensitive, (b) in the intended
  store (Keystore/Keychain-backed, encrypted), and (c) protected at rest? Two of three
  is the typical finding.
- **Leakage channels beyond files** (static pointers; run each on a device with `references/android-dynamic-platform-resilience.md` step 5 / `references/ios-dynamic.md`, with its control):
  - *Clipboard*: copy actions on sensitive fields (`ClipboardManager.setPrimaryClip`, `UIPasteboard.general`); Android 13+ `ClipDescription.EXTRA_IS_SENSITIVE` marks content sensitive; iOS `.localOnly`/`.expirationDate` options.
  - *Keyboard cache*: credential/secret inputs without `textPassword`/`textNoSuggestions` (Android `inputType`), `isSecureTextEntry`/`autocorrectionType = .no` (iOS).
  - *Logs*: `Log.d/v/i` and `println` in release code, `NSLog`/`os_log` with sensitive values; confirm with `adb logcat` after a login.
  - *Screenshots/recents*: `WindowManager.LayoutParams.FLAG_SECURE` (or `setRecentsScreenshotEnabled(false)`) on sensitive activities; iOS cover view on backgrounding.
  - *Notifications*: sensitive content in notification text on the lock screen (`setVisibility`, iOS notification content).
  - *Backups*: Android `allowBackup`, `fullBackupContent`/`dataExtractionRules` exclusions (note: `adb backup` excludes app data for Android 12+ targets unless debuggable, so verify by rules, not by extraction); iOS `isExcludedFromBackup` on secret-bearing files, and the encrypted-backup keychain behaviour in `references/ios-dynamic.md` step 6.

## Client-side checks (both platforms)

Licence/validation, feature gating, integrity flags enforced only in the client: same
assessment as `thick-client-methodology` — *does the server re-enforce?* (`skill_ref('thick-client-methodology', 'secrets-memory')`
covers the desktop analogue's judgement framework; on mobile the checks sit in the
decompiled source and in native `.so` code — the latter is `binary-methodology`.)
A client-side check with server-side re-validation = control working; record and move
on (`rules/core.md` §9).

## Reporting discipline

Each confirmed secret/cryptographic finding cites: the exact source location
(file:line, or plist path), the dynamic confirmation (what you did with it), and the
evidence file — not the value (`rules/core.md` §8). A key extracted but never
demonstrated reaching anything is a *lead*; say "extracted, impact untested" explicitly.
