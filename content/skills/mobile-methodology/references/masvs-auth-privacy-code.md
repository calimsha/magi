# MASVS-AUTH, MASVS-PRIVACY & MASVS-CODE — Procedures for Both Platforms

Operator-provisioned tools used here: check `command -v jadx apktool aapt frida objection rabin2 readelf checksec sqlite3 trivy`, and the proxy on the pod.
If a required tool or device is missing, hand back its exact prerequisite; workers do not install it (`rules/core.md` §5). Other
branches may continue without claiming the missing coverage.

Scope/ROE: static checks on the artifact are free. Runtime checks need the device path from `references/android-dynamic-setup-frida.md` / `references/ios-dynamic.md`;
captures made with a real user's account are the user's data (use provisioned test accounts, `cred-use` for the credentials). Report each category as **tested / partially tested / untested** with the reason (MASVS mapping rule: `SKILL.md`).
Test titles below are MASTG v2 atomic tests (`mas.owasp.org/MASTG/tests/`); cite the title, check the live list before quoting an ID.

---

## MASVS-AUTH — authentication and authorization on the device

The server decides who the user is; the app holds a credential safely and proves user presence when it says it does. A client-only check that gates a protected action is a bypass candidate; it is a *finding* only if the server does not re-enforce
(`SKILL.md` "Backend through the app").

### A1 — Local authentication: event-bound or crypto-bound (biometrics, PIN/passcode)

1. **Find every gate.** Android: `BiometricPrompt`, `BiometricManager.canAuthenticate`, `KeyguardManager.isDeviceSecure`, `FingerprintManager` (deprecated), custom PIN screens. iOS: `LAContext.evaluatePolicy`, `SecAccessControlCreateWithFlags`.
   `rg -n 'BiometricPrompt|setUserAuthenticationRequired|setInvalidatedByBiometricEnrollment|CryptoObject|authenticate\(' jadx-out/`; on iOS `rabin2 -zz Payload/App.app/App | rg -i 'LAContext|evaluatePolicy|kSecAccessControl'`.
2. **Classify each gate.**
   - **Event-bound** — the callback/boolean (`onAuthenticationSucceeded`, `evaluatePolicy` returning true) unlocks the feature, with no cryptographic object tied to the success. A single hook or a manual callback call
     defeats it (iOS: `ios ui biometrics_bypass` in objection demonstrates it against `LAContext`; Android: hook the `AuthenticationCallback`).
   - **Crypto-bound** — the protected secret is a Keystore key created with `setUserAuthenticationRequired(true)` and used through a `BiometricPrompt.CryptoObject`
     (iOS: a keychain item whose access control requires `.biometryCurrentSet`/`.userPresence`, so the Secure Enclave releases it only after authentication). A hook cannot make the key usable.
3. **Check the surrounding policy** — Android: key validity (`setUserAuthenticationParameters(timeout, type)`; a long timeout lets any process use the key for that window; `0` means every use authenticates),
   `setInvalidatedByBiometricEnrollment(true)` so a newly enrolled fingerprint invalidates the key, `BIOMETRIC_STRONG` versus `BIOMETRIC_WEAK` (only strong biometrics can back a `CryptoObject`), and a `DEVICE_CREDENTIAL` fallback that
   weakens a biometric-only promise. iOS: `.biometryCurrentSet` versus `.biometryAny`, `kSecAttrAccessible…ThisDeviceOnly`.
   MASTG covers these as the "Event-Bound Biometric Authentication", "Fallback to Non-Biometric Authentication", "Detecting Biometric Enrollment Changes" and "Keys … Extended Validity Duration" series.
4. **Prove it dynamically** on an authorised device (path A / R2): hook the callback or run `ios ui biometrics_bypass`, then exercise the protected action. Positive result: the action proceeds without a biometric.
   **Negative control**: the crypto-bound variant — the same hook leaves the key unusable and the call fails.
5. **Is the gate meaningful?** An event-bound gate that only guards a screen whose data the server serves to any valid session is a UI finding of low value; one that releases a stored credential or authorises a transaction locally is the finding.

PIN/passcode screens: where is the PIN verified (server, Keystore-bound derivation, or a local comparison to a stored value)? A locally compared PIN is brute-forceable by hooking the comparison or reading the hash/salt from storage; check the attempt limit, lockout,
the KDF behind the stored value, and that the counter survives app data clearing/reinstall only when the server enforces it.

### A2 — OAuth/OIDC and token handling in the app

| Check | How | Finding signal |
|---|---|---|
| User agent | a system browser tab (Android Custom Tabs, iOS `ASWebAuthenticationSession`) versus an in-app `WebView`/`WKWebView` for the sign-in page (RFC 8252) | embedded WebView: the app can read the credentials and sessions are not shared |
| Redirect scheme | claimed HTTPS redirect (Android App Links with `autoVerify`, iOS Universal Links) versus a private-use scheme (`myapp://cb`) | another installed app can register the same custom scheme and receive the authorization code; confirm in the manifest/Info.plist and on a device with a second test app |
| PKCE | authorization request carries `code_challenge` with `S256`, not `plain` (RFC 7636); `state` present and checked | a code intercepted from a hijacked redirect can be redeemed |
| Token storage | where access/refresh tokens land (`references/static-secrets.md` storage review); Keystore/Keychain-backed vs plaintext prefs/plist | plaintext token store |
| Refresh/session lifetime | refresh-token rotation, absolute expiry, behaviour after the refresh token is replayed | non-rotating long-lived refresh token, no revocation |
| Logout | local wipe **and** server-side revocation (call the revoke endpoint; replay the old token) | logout leaves a valid server session |
| Token logging/leakage | `logcat`, URL query parameters, crash reports | token in logs/URLs |

RFC 8252 (OAuth for native apps), RFC 7636 (PKCE), RFC 9700 (OAuth security BCP). Server-side validation of redirect URIs, PKCE enforcement and token binding are the identity provider's
side: `skill_ref('web-authz', 'oauth')` / `skill_ref('web-authz', 'oidc')` on the captured flow.

### A3 — Authorization and session behaviour the app exposes

Role-gated screens, feature flags and entitlement checks decided only in the client: change the value (Frida hook, edited local preference) and call the matching API with the **other** user's/lower role's session in the proxy;
the server's answer is the verdict (`web-authz`). Record the client-side check and the server result together.

Completion criterion for MASVS-AUTH: every local-auth gate classified (event/crypto-bound) with its dynamic result or an untested reason; the OAuth table filled from the captured flow; token storage and logout verified against the server;
backend verdicts handed to the web skills.

Passkey sign-in, integrity or attestation tokens and mini-app launch data: `references/server-trust-signals.md`. A
model in the app that can call functions: `references/on-device-ai.md`.

---

## MASVS-PRIVACY — what leaves the device, to whom, and under what consent

Compare observed behaviour with the app's declarations (store privacy labels, privacy policy, consent UI). Collect the declaration first: the client's Google Play Data safety form and Apple
App Privacy details, or ask for them in the hand-back. Without a declaration the output is an inventory, not a mismatch finding.

1. **SDK inventory (static).** Android: package prefixes of third-party code in `jadx-out/`/`apktool-out/smali*` (analytics, ads, attribution, crash, session-replay, push, social login), the manifest's `uses-permission` list
   (`aapt dump permissions app.apk`; `com.google.android.gms.permission.AD_ID`, `READ_PHONE_STATE`, `ACCESS_FINE_LOCATION`, `READ_CONTACTS`), tracker-signature scanners (Exodus Privacy's `exodus-standalone`, MobSF's trackers report, if installed). iOS:
   `Frameworks/*.framework` and `*.bundle`, `PrivacyInfo.xcprivacy` privacy manifests (declared collected data types, tracking domains, required-reason APIs), `NSUserTrackingUsageDescription` and
   purpose strings (`NSLocationWhenInUseUsageDescription`, `NSContactsUsageDescription`…). Record the **SDK name, version, and the data it is configured to collect**; a version needing an advisory check goes to the `cve` helper with the exact product, version and path. MASTG: "References to SDK APIs Known to Handle Sensitive User Data" and its runtime twin.
2. **Pre-consent traffic (dynamic).** Fresh install, no interaction, proxy capturing from the first launch (`references/android-dynamic-setup-frida.md` step 2 / `references/ios-dynamic.md`): list every host contacted before the consent prompt is answered.
   **Control working** = nothing but essential first-party calls until consent; **finding** = advertising/analytics/attribution calls, device identifiers (advertising ID, `ANDROID_ID`, IDFA/IDFV, IMEI-class values) or location in those requests.
   Then decline consent and repeat: the traffic must not resume. Check where consent state is held (for TCF-based consent SDKs the `IABTCF_TCString` value in SharedPreferences) and whether a hook flipping it changes the traffic (client-only enforcement) — a finding only with a stated privacy rule at stake.
3. **Data minimisation and declaration match.** For each request body and header class record the data categories (identifiers, contact, location, usage, content) and the destination; compare with the declaration: undeclared collection and undeclared tracking domains are
   the findings (MASTG: "Undeclared Known Tracking Domains", "Undeclared PII in Network Traffic Capture"). Permissions requested but never exercised, or exercised without a rationale string, are separate lines (MASTG: "Dangerous App Permissions", "Purpose String Accuracy …").
4. **Local privacy leaks** (also MASVS-STORAGE): analytics/crash SDK caches holding PII, clipboard/keyboard caches, notification content on the lock screen, screenshots/recents (`references/android-dynamic-platform-resilience.md` step 5; iOS `UIApplicationDelegate` snapshot handling, `references/static-secrets.md`).
5. **User control**: data deletion/export entry points exist and call a server API (capture it); account deletion actually revokes the session (`web-api`/`web-auth` re-test of the old token).

Completion criterion for MASVS-PRIVACY: SDK table, the pre-consent host list with the verdict per host (essential / non-essential), the declaration-versus-observed comparison, and the stated limits (no declaration supplied, no real users, server-side data handling not visible from the client).

---

## MASVS-CODE — build hygiene, dependencies, error handling, platform currency

| Check | Android | iOS |
|---|---|---|
| Platform floor/target | `aapt dump badging app.apk` → `minSdkVersion`, `targetSdkVersion`; `minSdkVersion` below 24 keeps legacy trust/permission behaviours, a low `targetSdkVersion` opts out of newer platform restrictions (cleartext defaults, exported-component rules, `adb backup` data exclusion) | `MinimumOSVersion` in `Info.plist` |
| Debug and test builds | `android:debuggable="true"`, `android:testOnly`, debug-only classes/logging left on | `get-task-allow` entitlement in a store build, debug symbols, test endpoints in config |
| Third-party dependency inventory | `unzip -l app.apk` filtered for `META-INF/*.version` (Gradle libraries ship version files), SDK package prefixes in jadx, bundled `.so` names/strings; with source/Gradle: `./gradlew dependencies`, `trivy fs --scanners vuln .` | `Frameworks/`, embedded `.bundle`s and `Info.plist` versions, statically linked SDK strings; CocoaPods/SwiftPM lockfiles if source is available |
| Known-vulnerable components | version → advisory lookup by the `cve` helper (product, exact version, file path); record identification confidence: a library recognised from a `.version` file is high, from a class-name guess is low | same |
| Native hardening | `checksec --file=lib/arm64-v8a/libx.so` or `readelf -h -d -l`: PIE, full RELRO, stack canary, no text relocations, stripped symbols | `rabin2 -I Payload/App.app/App` (pic, canary), ARC enabled, PIE in `otool -hv` on a Mac |
| Error handling | crash/exception output in `logcat`, verbose server errors surfaced to the UI, stack traces in crash reporters carrying PII, `StrictMode` violations logged in release | `NSLog`/`os_log` of sensitive values (Console/`idevicesyslog`) |
| Input handling at trust boundaries | deep-link parameters, intent extras, `ContentProvider.query` with string-concatenated SQL, `ObjectInputStream`/`Parcelable` readers, WebView `evaluateJavascript` with concatenated data (`references/android.md`) | URL scheme handler parameters, `NSKeyedUnarchiver` without secure coding, `WKScriptMessageHandler` payloads |
| Update enforcement | does an old app version still talk to the API (try the old version's token/endpoint set); in-app update/forced-update logic | same |
| Code protection (resilience, not hygiene) | R8/ProGuard name mangling visible in jadx output, string encryption, native packing — MASVS-RESILIENCE "obfuscation" tests | symbol stripping, string obfuscation |

Source available → the language audit (`skill_load('code-audit-methodology')`); native library reversing → `skill_ref('binary-methodology', 'static-analysis')`; the hardening flags above also tell which exploit mitigations a native
bug would meet (`skill_ref('binary-methodology', 'platform-variants')` for arm64/PE).

Completion criterion for MASVS-CODE: a table of the rows above with value or "not applicable/untested", the dependency list with confidence per entry, and advisory results from the `cve` helper (or the stated reason none were checked).

## Next steps

- Local-auth gate classified event-bound and the action it protects is server-visible → test the captured request with `web-authz` / `web-auth` (endpoint inventory first: `skill_ref('web-api', 'recon')`).
- Pre-consent traffic or SDK data flows needing a deeper server-side look → `skill_ref('web-api', 'recon')`.
- Hook-driven checks to run → `references/android-dynamic-setup-frida.md` / `references/ios-dynamic.md`.
- Storage and crypto findings feeding AUTH (token in plaintext) → `references/static-secrets.md`.
- Firebase/GCP-style keys discovered in the SDK inventory → `skill_ref('cloud-gcp-methodology', 'firebase-dataml')`.
