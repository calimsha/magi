
# Code Audit Mobile & Cross-Platform Source — Swift, Objective-C, Dart/Flutter (and Kotlin pointers)

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: the analysers are thinner here than elsewhere, and what is *not* available belongs in the write-up. Packaged apps
without source (an `.ipa`, an `.apk`) are `mobile-methodology`.

## 1. Tooling reality (check, then say it in the write-up)

- **CodeQL:** the Swift extractor requires **macOS** (Swift 5.4-6.3), and
  Objective-C is not a supported language.
  A Linux pod therefore has no CodeQL coverage for either; Objective-C/C code reached through the C family is
  the only partial exception (`references/lang-c-cpp.md`). Kotlin is analysed by the Java extractor on a
  buildable project (`references/lang-java-jvm.md`).
- **semgrep:** Swift and Kotlin are generally available with cross-function dataflow in
  the commercial tier, Dart is experimental.
  Establish with a known-positive (section 5) what the installed community CLI does with a `.swift` or `.dart` file.
- **No toolchain for building iOS or Flutter apps** is installable. The C, Java, Node, Python, Go, Rust, PHP, Ruby
  and .NET toolchains are installable on request: a code audit installs those its map names before the first
  stage, and `tool_request(tool="toolchain-<lang>")` asks for any other. `swift build`, `xcodebuild`, `flutter` and `dart` are unavailable unless
  `command -v` finds them; if missing, hand back that prerequisite and continue with `rg` and reading.
- **Dynamic verification needs a device or simulator** the operator provides (`mobile-methodology`,
  `skill_ref('mobile-methodology', 'ios')`, `skill_ref('mobile-methodology', 'frida-dynamic')`). Without one the
  fidelity of any PoC is `none` and the finding stands as a traced, unverified candidate with the missing piece
  stated (`skill_ref('code-audit-methodology', 'dynamic-verification')`).

So: **`rg` plus reading is the default method**, semgrep only after it fires on your seeded fixture, and the
write-up states that no interprocedural analysis covered the tree.

## 2. Entry points

The attack surface is the ways other apps, web pages, the OS, the network and the user's data reach the app.
Grep each, then read the handler:

| Platform | Entry | Declared in / grep |
|---|---|---|
| iOS | custom URL schemes | `Info.plist` `CFBundleURLTypes`; handlers `application(_:open:options:)`, `scene(_:openURLContexts:)`, `application:openURL:options:` |
| iOS | universal links | `applinks:` in the entitlements; `application(_:continue:restorationHandler:)`, `NSUserActivity` |
| iOS | push, shortcuts, extensions | `didReceiveRemoteNotification`, `UIApplicationShortcutItem`, Share/Intents/Widget extension targets, `INIntent` handlers |
| iOS | WebView bridges | `WKScriptMessageHandler.userContentController(_:didReceive:)`, `add(_:name:)` |
| iOS | pasteboard, document types | `UIPasteboard.general`, `CFBundleDocumentTypes`, `UIDocumentPickerDelegate` |
| Android (Kotlin/Java) | exported components, deep links, receivers | manifest `exported`, `intent-filter`, `onReceive`, `ContentProvider.query/openFile`; `getIntent().getXExtra`; `@JavascriptInterface` (`references/lang-java-jvm.md`; `skill_ref('mobile-methodology', 'android')` for the manifest review) |
| Flutter | platform channels | Dart `MethodChannel(...).setMethodCallHandler` (calls **into** Dart); in the native shells, `FlutterMethodChannel.setMethodCallHandler` (Swift/ObjC) and `MethodCallHandler` (Kotlin) are the entry points that take **Dart-supplied arguments** into native code |
| Flutter | deep links and routing | `app_links`, `uni_links`, `go_router` `redirect`, `Uri.base` (web); the native URL handlers above still run first |
| Flutter | WebViews | `webview_flutter` `JavaScriptChannel`/`addJavaScriptChannel`, `JavaScriptMode.unrestricted`, `flutter_inappwebview` handlers |
| all | the network client | the API the app talks to is the real server (`skill_ref('web-api', 'recon')`); the app's own checks (licence, role, price) are client-side and bypassable: the finding is whether the **server** re-enforces them |

For each handler record the **caller** (any app, any web page, only the system), what it does with the input
(navigate, authenticate, perform an action, load a URL into a WebView) and whether it asks the user first.
A URL-scheme handler that performs a state change or loads an attacker URL with a privileged bridge is the
mobile analogue of an unauthenticated route.

## 3. Sink and configuration catalogue

**Swift / Objective-C**

| Class | Look for | Finding when |
|---|---|---|
| Transport | `NSAllowsArbitraryLoads` and `NSExceptionDomains` in `Info.plist`; a `URLSessionDelegate` `urlSession(_:didReceive:completionHandler:)` that calls `.useCredential` with `URLCredential(trust:)` unconditionally; AFNetworking `allowInvalidCertificates = YES` / `validatesDomainName = NO`; Alamofire `DisabledTrustEvaluator`; `kCFStreamSSLValidatesCertificateChain` false | production builds accept any certificate (`skill_ref('code-audit-methodology', 'crypto-symmetric-tls')`, section 7) |
| Storage | `UserDefaults` / plist / Core Data / SQLite holding tokens; Keychain items with `kSecAttrAccessibleAlways` (deprecated) or no accessibility class; `kSecAttrSynchronizable` on a secret | secrets at rest with weak protection |
| Local authentication | `LAContext.evaluatePolicy` whose boolean result gates a feature | the gate is a client-side `if` (an instrumented runtime flips it); a Keychain item with a biometric `SecAccessControl` (`.biometryCurrentSet`) is cryptographically bound |
| Deserialization | `NSKeyedUnarchiver.unarchiveObject(with:)`, `unarchiveObjectWithData:`; `NSCoding` without `NSSecureCoding`; `PropertyListSerialization` into custom classes | untrusted bytes decode into attacker-chosen classes; the repair is `unarchivedObject(ofClass:from:)` with `requiresSecureCoding` |
| WebViews | `WKWebView` `evaluateJavaScript("…\(input)…")`, `loadHTMLString(_, baseURL: nil)` with remote content, `loadFileURL(_:allowingReadAccessTo:)` with a broad root, `setValue(true, forKey: "allowFileAccessFromFileURLs")`, message handlers acting on page data | script injection, local-file exposure, a page driving a native action |
| Injection | `NSPredicate(format:)` / `sqlite3_exec` / `String(format:)` built from input; `NSLog(userString)` (a format-string bug in Objective-C); `system`/`NSTask` | the usual sinks (`web-injection-sqli`, `web-injection-other`) |
| Crypto | `CC_MD5`, `CC_SHA1`, `CCCrypt` with `kCCOptionECBMode` or a literal IV/key; `rand()`/`random()` for tokens (`SecRandomCopyBytes` is the repair) | `skill_ref('code-audit-methodology', 'crypto-symmetric-tls')`, section 6 |
| Logging and leakage | `NSLog`/`print` of secrets; `os_log` with `%{public}@` on a sensitive value (dynamic strings are private by default; `%{public}` makes them readable); `UIPasteboard.general` writes of secrets; no snapshot protection | `skill_ref('code-audit-methodology', 'error-handling-logging')`, section 5 |

**Dart / Flutter**

| Class | Look for | Finding when |
|---|---|---|
| Transport | `HttpClient().badCertificateCallback = (cert, host, port) => true`; `dio` configured through its HTTP client adapter with the same callback; `SecurityContext` with `setTrustedCertificatesBytes` unneeded; plain `http://` URLs | production code accepts any certificate |
| Storage | `shared_preferences` (plain), `sqflite`/`hive` unencrypted holding tokens; `flutter_secure_storage` (Keychain / Android Keystore-backed) is the repair; options such as `encryptedSharedPreferences` or an iOS `accessibility` setting weakened | secrets at rest |
| Secrets in the build | `String.fromEnvironment`, `--dart-define`, API keys in `lib/` or `assets/` | the AOT binary and assets are readable: a client-side secret is public (`skill_ref('code-audit-methodology', 'secrets-history')`) |
| Crypto | `Random()` instead of `Random.secure()`; `crypto` package `md5`/`sha1`; `encrypt` package `IV.fromLength(16)` (zero IV) or `Encrypter(AES(key, mode: AESMode.ecb))` | `skill_ref('code-audit-methodology', 'crypto-symmetric-tls')`, section 6 |
| Injection | `sqflite` `rawQuery('… $x')`/`rawInsert` with interpolation; `Process.run`/`Process.start` with request-derived arguments; `jsonDecode` results cast without validation | the usual sinks |
| Debug-only checks | `assert(...)`, `kDebugMode` guards | `assert` is compiled out of release builds: a security check written as one is absent in production |
| Platform channels | native handlers trusting arguments from Dart; Dart code trusting results | the channel is a trust boundary only if untrusted data can reach it (a deep link, a WebView message) |
| Build hardening | release without `--obfuscate --split-debug-info` | recovery aid for reverse engineering, a hardening note unless the brief scopes tamper resistance |

**Kotlin/Android pointers.** Sinks are the JVM's (`references/lang-java-jvm.md`); the platform items
read in source are: `PendingIntent` created `FLAG_MUTABLE` around an implicit or empty `Intent` (intent
redirection), `registerReceiver` without `RECEIVER_NOT_EXPORTED` for non-system broadcasts (required when
targeting Android 14), `WebView.setJavaScriptEnabled` plus `addJavascriptInterface`, `setAllowFileAccess` and
file-URL loading, `Intent.parseUri`/`startActivity(intent.getParcelableExtra(...))` forwarding a caller-supplied
intent, `android:allowBackup` and `android:debuggable` in the manifest, `NetworkSecurityConfig` with
`cleartextTrafficPermitted` or a trust-all `TrustManager`. The unpack-and-manifest workflow is
`skill_ref('mobile-methodology', 'android')`; Kotlin coroutines launched in `GlobalScope` outliving their
caller are the concurrency analogue of `skill_ref('code-audit-methodology', 'concurrency-races')`.

## 4. Dependency and supply-chain inventory

Lockfiles are ground truth: `Package.resolved` (SwiftPM), `Podfile.lock`, `Cartfile.resolved`,
`pubspec.lock`, Gradle's `gradle.lockfile` or dependency listing. Read for: a dependency pinned to a branch or
a `:git =>` source rather than a version, SwiftPM `.binaryTarget` entries (a prebuilt binary the repository
does not contain), Pods with `script_phases` and `prepare_command` (code that runs at install,
`references/lang-node-ts.md`'s install-hook point), and SDKs that collect data the privacy manifest must
disclose (`PrivacyInfo.xcprivacy`). Advisory currency for a pinned version is the handler's `cve` helper
(`skill="cve-research"`).

## 5. Calibration, evidence, proof, completion

**Known-positive calibration.** Write a scratch `.swift` (and `.m`, `.dart`) file containing one instance each
of: an unconditional trust-all `URLCredential(trust:)`, an `NSKeyedUnarchiver.unarchiveObject`, an
`HttpClient().badCertificateCallback = ... => true`, a `Random()` token. Run the sweep (`rg`) and any semgrep
rule over it. A rule that does not fire on the seeded file has told you nothing about the tree; fall back to `rg`
and say so (`skill_ref('code-audit-methodology', 'model-packaging-calibration')`, the calibration harness).

**Caller-side evidence.** For an entry-point finding: the declaration (`Info.plist` scheme, entitlement,
manifest entry), the handler `file:line`, the sink it reaches, and who can invoke it. For a client-side
control: the server request the app makes and whether the server enforces the same rule (the part that decides
severity).

**Impact** is the attacker's position (any app on the device, a web page, a network attacker, someone with the
device) against what the sink gives (account action, token disclosure, local file read, code in a WebView
bridge). **Proof** is static in the pod: the traced path plus, where the logic lives on the server, a local
server instance exercised with the app's own request. Device-level confirmation is the operator's
simulator/device under `mobile-methodology`.

**Completion.** Every entry in the section-2 table that exists in the tree has a handler, a caller and a verdict;
every transport and storage row of section 3 has the production configuration quoted; the write-up states the
analyser coverage (reading and `rg`; semgrep after calibration; no CodeQL) and that no build or device
verification was available unless it was.

## Next steps

- Unpacking a built app, manifest/plist review and runtime hooking → `mobile-methodology` (`skill_ref('mobile-methodology', 'android')`, `skill_ref('mobile-methodology', 'ios')`, `skill_ref('mobile-methodology', 'frida-dynamic')`)
- Kotlin and the JVM sink catalogue → `references/lang-java-jvm.md`; Objective-C/C parsers → `references/lang-c-cpp.md`
- The server the app talks to → `skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`, `skill_ref('code-audit-methodology', 'session-csrf-review')`, `web-api`
- Triaging a large `rg` sweep → `skill_ref('code-audit-methodology', 'taint-triage')`
