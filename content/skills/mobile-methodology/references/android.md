# Android — APK Unpacking, Manifest Review, Components

Scope/ROE: artifact work in `/workspace` is free. A client device/emulator: installs,
proxy CA installation, Frida attachment are `state-change` (`rules/core.md` §2); lab/CTF
emulators are yours. Tools "if installed" — `command -v apktool jadx aapt adb` first
(`rules/core.md` §5).

## Unpack

```bash
# resources + manifest, decoded (apktool)
apktool d app.apk -o apktool-out/
# Java source decompiled (jadx) — the primary reading lane
jadx app.apk -d jadx-out/   # or: jadx-gui for interactive browsing
# binary manifest peek when apktool is unavailable
aapt dump badging app.apk | head -20
```

Split APKs (`XAPK`/`AAB`-derived bundles): each split carries part of the manifest/
resources; the base split holds the manifest — unpack all splits and work from the base.
Read `AndroidManifest.xml` (apktool output) first, always.

## Manifest review (the platform attack-surface inventory)

- **Exported components** (`exported="true"`, or any component with an intent-filter —
  implicit export): activities, services, receivers, providers. Each exported component
  is callable by *any* app on the device. For each: what does it do with its intent
  extras? (`jadx`-out source for the handler.) An exported component that reflects an
  extra into a file path, a URL, a `WebView` load, or a command = the IPC finding class.
- **`android:debuggable="true"`** — debuggable release build (finding lead; also enables
  runtime inspection on a device).
- **`android:allowBackup="true"`** — app data extractable via backup tooling (finding
  lead; matters when the app stores secrets locally).
- **`networkSecurityConfig`** (`res/xml/`): `cleartextTrafficPermitted` (HTTP endpoints in
  a release build), `trust-anchors` additions (user-added CAs — a pinning/CA discipline
  observation), `cleartextTrafficPermitted` on specific domains, `certificateTransparency`
  and `domainEncryption` (Encrypted Client Hello) elements (`references/frida-dynamic.md`).
- **Custom permissions** with `protectionLevel="normal"`/`dangerous` guarding
  sensitive providers/receivers — a weak guardrail finding class.
- **Deep links / intent filters**: schemes (`myapp://`), `BROWSABLE` categories,
  `autoVerify` app links (assetlinks.json on the web side). Each is a remote-entry
  surface — see the dynamic pass (`references/android-dynamic-platform-resilience.md` step 5).
- **`usesCleartextTraffic="true"`** on the application element (legacy pre-NSC flag).

## Static reading order (jadx output)

1. Entry activities (from the manifest) → their `onCreate` flows.
2. Network client setup: base URLs, interceptors (OkHttp interceptor chains —
   where pinning is implemented), auth-header construction.
3. `SharedPreferences` / SQLite helper classes → what is stored where
   (`static-secrets.md`).
4. WebView setups: `setJavaScriptEnabled`, `addJavascriptInterface` (a
   JS-reachable object with dangerous methods = the RCE-from-XSS class),
   `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`, `onReceivedSslError`
   handlers calling `handler.proceed()` (accepts invalid certs).
5. Crypto: `Cipher.getInstance("AES")`-without-IV/explicit-mode calls, ECB mode,
   hardcoded `SecretKeySpec` bytes (`static-secrets.md`).
6. Root/tamper detection: `su` path checks, package-name checks, Play Integrity API
   calls, native-lib loading (`lib*.so` via `System.loadLibrary`) — the
   anti-tampering inventory for the bypass pass (`frida-dynamic.md`).

## MASVS-PLATFORM review (static, then exercise with `references/android-dynamic-platform-resilience.md` step 5)

For each row: find it in the manifest/jadx output, decide reachability by another app (exported, permission, `grantUriPermissions`), then confirm
dynamically with the positive result and its control. MASTG v2 titles in parentheses.

| Surface | What to read | Finding signal |
|---|---|---|
| **Exported activities/services/receivers** (Exported And Unprotected Activities/Services/Broadcast Receivers) | `exported="true"`, or an intent filter with no explicit `exported` when `targetSdk < 31` (implicitly exported; Android 12+ targets must declare it); `android:permission` on the component and its protection level; handler code that uses extras | extra reaches a path, URL, WebView load, `Runtime.exec`, SQL, or a privileged action without a permission or caller check |
| **Intent redirection** | an exported component that takes a nested `Intent`/`Parcelable` extra and passes it to `startActivity/startService/sendBroadcast` (`getIntent().getParcelableExtra("next")`), or `Intent.parseUri` on attacker text | the caller reaches a non-exported component with this app's identity and permissions (section below: what Android 16 blocks) |
| **PendingIntent** (References to Insecure PendingIntent Creation) | `PendingIntent.getActivity/getBroadcast/getService` with `FLAG_MUTABLE`, an empty or implicit base intent, or no flag at all on `targetSdk < 31` (apps targeting Android 12+ must pick `FLAG_IMMUTABLE` or `FLAG_MUTABLE`) | a mutable PendingIntent handed to another app (notification, `AlarmManager`, a returned result) lets that app fill in action/component/extras and send it as this app; Android 14 targets also reject a mutable PendingIntent wrapping an implicit intent — read the target API's "safer intents" notes |
| **Implicit intents with sensitive extras** (Implicit Intents Used for Internal App Communication; Missing Validation of Data Returned from Implicit Intents) | `sendBroadcast(new Intent("com.vendor.ACTION").putExtra(...))` without a package/permission; `startActivityForResult` results used unchecked | any app registering the action receives the extra; a spoofed result is trusted |
| **Content providers** (SQL Injection in Content Providers; Unauthorized Database Access; Oversharing of File-Based Providers) | `<provider exported/grantUriPermissions/readPermission/writePermission/pathPermission>`; `query()/openFile()` bodies; `FileProvider` `res/xml/*paths*.xml` with `<root-path>` or `<external-path path=".">`; `rawQuery` with concatenation | `content query` returns rows to an unprivileged caller; `..` traversal in `openFile`; a FileProvider whose paths cover app data or the whole storage root |
| **Deep links / App Links** (Missing Input/Source Validation in Custom URL Scheme Handlers) | `<intent-filter>` with `BROWSABLE`, `scheme`/`host`/`pathPrefix`, `autoVerify` and the site's `/.well-known/assetlinks.json` | a custom scheme any app can also claim; parameters reaching WebView loads, file paths, auth state changes; unverified links opened without chooser |
| **Tapjacking / overlay** (References to Overlay Attack Protections) | `filterTouchesWhenObscured="true"`/`setFilterTouchesWhenObscured`, `onFilterTouchEventForSecurity`, `FLAG_WINDOW_IS_OBSCURED` checks on sensitive buttons (permission grants, payment confirm, auth) | a sensitive screen with none of these, on a `minSdk` that predates the platform's own untrusted-overlay touch blocking (introduced with Android 12) |
| **Runtime permissions** (Dangerous App Permissions) | `aapt dump permissions app.apk` / `adb shell dumpsys package PKG` (granted state); `pm list permissions -g -d`; use of each permission in code | permissions not needed for any observed feature; sensitive data accessed before a rationale/consent |
| **WebView** (Attacker-Controlled URI in WebViews; Overly Broad File Read Access; Native Code Exposed Through WebViews) | `setJavaScriptEnabled`, `addJavascriptInterface` classes and their `@JavascriptInterface` methods, `setAllowFileAccess`, `setAllowFileAccessFromFileURLs`, `setAllowUniversalAccessFromFileURLs`, `setWebContentsDebuggingEnabled(true)` in release, `shouldOverrideUrlLoading`/`onReceivedSslError` handling | attacker URL loaded with a bridge exposed; file:// content readable from a web origin |
| **Task hijacking** | `taskAffinity`, `launchMode`, `allowTaskReparenting` on the target; the hijacking manifest is the other app's (it declares the target's affinity), so the target's flags only narrow it, and `taskAffinity=""` removes the default affinity | with a test app on an owned device, `adb shell dumpsys activity activities` shows its activity in the target's task (Android 11 and later carry the platform's patches: record the API level); a manifest flag alone is not a proof |

Run each as the adb shell user, not root, with a negative control per row (procedure in `references/android-dynamic-platform-resilience.md` step 5).

## A forwarded intent reaches what the sender cannot

- **Assumption:** a non-exported component is reached only by its own app, and filter matching confines what
  an `intent:` link can launch.
- **Signal:** `shouldOverrideUrlLoading` or a deep-link handler calling `Intent.parseUri`; a nested
  `Intent` extra that is started; `removeLaunchSecurityProtection` in the DEX.
- **Test:** test device. For a link, serve in the app's WebView
  `intent:#Intent;component=<pkg>/<internal.Activity>;end`, and, where the code clears the component but not the
  selector, `intent:#Intent;action=android.intent.action.VIEW;SEL;component=<pkg>/<internal.Activity>;end`. For an
  extra, send it from a helper app (`am start` cannot carry an `Intent`).
- **Proof:** the non-exported activity starts (`adb logcat`, `dumpsys`), with the direct `am start` refused.
- **Not it:** Android 16 blocks redirected nested intents by default unless the app opted out with
  `removeLaunchSecurityProtection()`: record the device's API level, and do not assume the block covers a URI the app
  parses itself. A browser rejecting a selector says nothing about the app's own WebView.
- **Siblings:** host allow-lists by `startsWith`/`contains` (`https://trusted.example@attacker.test/`,
  `https://trusted.example.attacker.test/`); an allow-listed domain that has lapsed and can be registered (report it;
  registering it needs the operator).

## Cross-platform bundles and mini-programs (the code is not in the DEX)

- **Flutter** (`lib/*/libflutter.so`, `libapp.so`): Blutter (`python3 blutter.py <unpacked apk>/lib/arm64-v8a out/`,
  arm64 Android and recent Dart only, needs a C++20 toolchain) recovers Dart class names, offsets, the object pool
  and a Frida script.
  https://github.com/worawit/blutter
- **React Native** (`assets/index.android.bundle`): `file` says whether it is Hermes bytecode; `hermes-dec` disassembles
  and decompiles it (https://github.com/P1sec/hermes-dec). Grep it for endpoints and keys; bytecode is not protection.
- **Expo over-the-air updates** (`expo.modules.updates.EXPO_UPDATE_URL` in the manifest, `EXUpdatesURL` in
  `Expo.plist`): without `expo.modules.updates.CODE_SIGNING_CERTIFICATE` (iOS `EXUpdatesCodeSigningCertificate`)
  whoever controls the update channel runs code in installed apps. The absent
  setting is a hardening lead; proof is an unsigned bundle from your own server running in an owned build.
- **WeChat mini-programs**: on a rooted lab device,
  `adb shell "su -c 'find /data/data/com.tencent.mm -name \"*.wxapkg\"'"`, pull the package and unpack it (`unveilr`;
  https://github.com/AnkioTomas/unveilr).

### Kotlin Multiplatform (KMP)

**Assumption:** the iOS binary must be reversed on its own.
**Signal:** `io.ktor` and `kotlinx.serialization` in the DEX, `composeResources` in the assets; in the IPA, `kfun:` symbols or Objective-C class names ending in `KotlinObjectHolder` or `KotlinThrowable`. Ktor and serialization alone also occur in plain Android apps: the iOS side decides.
**Where:** the shared module is JVM bytecode in the APK and native code in the IPA. Networking, serializers and business rules are usually shared; token storage, device checks and request signing are usually per platform.
**Test:** static. Read the APK first:

```bash
jadx -d out app.apk
grep -rnE 'PluginGeneratedSerialDescriptor|addElement\("|HttpClient\(|defaultRequest|[Cc]ertificatePinner' out/sources | head -50
strings -a Payload/App.app/App Payload/App.app/Frameworks/*.framework/* 2>/dev/null | grep -E 'kfun:|Kotlin(ObjectHolder|Throwable)|https?://' | sort -u | head -50
```

R8 renames classes and methods, so an empty grep is no answer: search `out/sources` for the JSON field names seen in traffic. A statically linked framework has no directory of its own: look in the main binary.
**Proof:** a base URL, path and field names read in the APK, found again in the iOS binary or its traffic. Then list what differs per platform, and test whether the server treats the two alike (`skill_ref('web-api', 'recon')`).
**Not it:** Flutter (`libflutter.so`), React Native (`index.android.bundle`), two separate native apps.
**Siblings:** pinning is per engine: OkHttp and the network security config on Android, `NSURLSession` on iOS; a CIO engine does its own TLS and, below Ktor 3.3.0, ignores the device proxy.

None of `blutter`, `hermes-dec` or `unveilr` is in the tool manifest: where `command -v` finds none, ask with
`gate_request(kind="operator")` (`rules/core.md` §5).

## adb (device/emulator attached — operator prerequisite)

The device appears to the pod as an adb host: `adb devices`, `adb shell pm list packages`,
`adb install`, `adb shell dumpsys package <pkg>` (the *effective* manifest — merges
library manifests), `adb logcat` (crash info, runtime errors). Proxy CA installation on
a client device is `state-change`; on a lab emulator it's yours. If no device is
attached: static work proceeds, dynamic threads stop-and-surface (SKILL.md
prerequisites note).

## Next steps

- Artifact unpacked and manifest inventoried → `references/static-secrets.md` for secrets, crypto
  and storage in the decompiled source.
- Device or emulator attached → `references/android-dynamic-setup-frida.md` for provisioning, the Frida/objection procedure
  and the component/storage exercises; `references/frida-dynamic.md` for pinning and detection assessment.
- Local-auth, OAuth, privacy and dependency checks (MASVS-AUTH/PRIVACY/CODE) → `references/masvs-auth-privacy-code.md`.
- API base URLs and auth-header construction read from the source seed the endpoint inventory
  for `skill_ref('web-api', 'recon')`.
- Native `lib*.so` that holds a check or key → `skill_ref('binary-methodology', 'static-analysis')`.
