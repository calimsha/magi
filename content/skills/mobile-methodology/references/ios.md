# iOS — Artifact Reality, Plists, Entitlements, Keychain

Operator-provisioned tools used here: check `command -v plistutil`, `command -v ldid`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: be explicit about what you have. A *decrypted* (decrypted-binary) IPA is the
analysis baseline; an encrypted App Store IPA without its decryption key yields
strings/resources but not disassembly. No jailbroken device and no decrypted IPA → the
static lane below is the whole engagement; say so in the hand-back rather than
approximating dynamic results (`mobile-methodology` SKILL prerequisites note).

## The artifact ladder (know which rung you're on)

| What you have | What it enables |
|---|---|
| Encrypted App Store IPA | `unzip` resource/asset/plist reading, `strings` on the encrypted binary (limited); no disassembly of the main binary |
| Decrypted IPA / decrypted main binary | Full static lane: disassembly/decompilation, class dumps, plist/entitlement reading — the standard starting point |
| Jailbroken device attached (operator-side, macOS or on-device tooling) | Dynamic lane: Frida runtime, keychain dump, runtime bypass work (`references/ios-dynamic.md`) |

Decryption of an App Store binary needs the app's fair-play key, obtainable on a
jailbroken device or via tooling running with the device attached on a Mac — a Linux pod
does not have this lane. Surface the prerequisite; don't fake it.

## Unpack and inventory

```bash
unzip App.ipa -d ipa-out/          # Payload/App.app/
plistutil -i ipa-out/Payload/App.app/Info.plist   # or plutil on macOS
# entitlements (embedded provisioning / code-signature)
codesign -d --entitlements - ipa-out/Payload/App.app   # macOS; Linux: ldid/jtool-class if installed
```

Read first:

1. **`Info.plist`** — URL schemes (deep-link surface, the iOS analogue of Android's
   intent filters), `NSAppTransportSecurity` (`NSAllowsArbitraryLoads` = cleartext
   allowed — finding lead; exception domains), background modes, file-sharing enabled
   (`UIFileSharingEnabled` → Documents is iTunes/Finder-visible).
2. **Entitlements** — keychain-access-groups (shared keychain with other vendor apps),
   app groups (shared containers), associated-domains (universal links), data-protection
   classes on entitlement-guarded features. Each is a cross-app boundary to check.
3. **Frameworks/bundles** in the app bundle (`Frameworks/*.framework`, `.bundle`) —
   third-party SDK inventory (analytics, auth SDKs). `kfun:` symbols or classes ending in
   `KotlinBase` are Kotlin Multiplatform: read the shared code in the Android build first,
   `references/android.md` § Kotlin Multiplatform (KMP).
   An SDK name and version needing an
   advisory check → a handler gives its `cve` helper (skill `cve-research`) the exact
   product, version and the plist/binary path it came from; other roles hand the fingerprint
   back. Verify before citing.

## Static pass on the decrypted binary

- **Class/layout dump** — on the pod: `rabin2 -c Payload/App.app/App` lists Objective-C classes and methods (radare2 is on the pod);
  Ghidra's Objective-C analyzer and `strings` for selectors. With macOS or `ipsw`/`dsdump`/`class-dump`-class tools if the operator provides them, full
  headers; Swift symbols via a demangler. Read the ObjC-visible surface: view controllers, auth/session classes, licence/validation classes.
- **Disassembly** — Ghidra/`radare2` on the pod (`binary-methodology` workflow:
  `skill_ref('binary-methodology', 'static-analysis')`); `strings` first for URLs,
  API-key shapes, JWT prefixes, Firebase-style config URLs (`static-secrets.md`).
- **Swift/ObjC specifics**: method swizzling points (the dynamic pass hooks them),
  `NSAllowsArbitraryLoads`-adjacent custom protocol handling, `WKWebView` config
  (`javaScriptEnabled` — default true on WKWebView; `WKScriptMessageHandler` exposed
  methods are the JS-bridge surface, the iOS analogue of `addJavascriptInterface`).

## MASVS-PLATFORM review (static, then `references/ios-dynamic.md`)

| Surface | What to read | Finding signal |
|---|---|---|
| **URL schemes / universal links** (Missing Input/Source Validation in Custom URL Scheme Handlers) | `CFBundleURLTypes` in `Info.plist`; associated domains in the entitlements plus the site's `/.well-known/apple-app-site-association`; handlers `application(_:open:options:)`, `scene(_:openURLContexts:)`, `application(_:continue:restorationHandler:)` | a custom scheme any app can claim, handler parameters reaching WebView loads/file paths/auth state, no check of `options[.sourceApplication]` where the action is sensitive |
| **WKWebView bridges** (Native Code Exposed Through WebViews; `evaluateJavaScript` series) | `WKUserContentController.add(_:name:)` handlers, `WKScriptMessageHandler` bodies, `evaluateJavaScript` with concatenated data, `loadFileURL(_:allowingReadAccessTo:)` scope, `javaScriptCanOpenWindowsAutomatically` | page script reaches a privileged native method; file read access to a broad directory |
| **Pasteboard** (Use of the iOS General Pasteboard) | `UIPasteboard.general` uses; `setItems(_:options:)` with `.localOnly`/`.expirationDate`; secure text entry on credential fields | secrets on the general pasteboard, readable by other apps and Universal Clipboard |
| **Extensions, app groups, UIActivity sharing** | `NSExtension` in `PlugIns/*.appex`, `com.apple.security.application-groups`, `UIActivityViewController` item types | an extension handing app data to a shared container without protection class; sensitive data in share sheets |
| **Entitlement-backed capabilities** (Entitlements for Unjustified Capability Exposure) | `codesign -d --entitlements -` / `ldid -e` output: keychain groups, associated domains, `get-task-allow`, background modes | capability with no matching feature; debuggable entitlement in a store build |
| **Permissions and purpose strings** | `NS*UsageDescription` keys against the APIs the code calls | API used without an accurate purpose string; permission requested at launch |
| **Backgrounding and snapshots** | `applicationDidEnterBackground`/`sceneDidEnterBackground` handling (blur/cover view) | the OS snapshot of a sensitive view is kept |
| **App Intents, Spotlight, widgets, Controls** | `AppIntents` types and their `authenticationPolicy` (unset means `alwaysAllowed`, also on a locked device), `NSUserActivity`, `CSSearchableItem` values, widget and Live Activity content | data shown or an action run on a locked device (`references/ios-dynamic.md` step 7) |

Pasteboard, snapshot and keyboard-cache checks overlap MASVS-STORAGE/PRIVACY; exercise them with `references/ios-dynamic.md` (`ios pasteboard monitor`) and record each with its control.

## Storage locations (what to pull from a device/jailbroken context)

- **Keychain** (the intended secret store): items readable per keychain-access-group;
  dump via tooling on the device (`references/ios-dynamic.md`: `ios keychain dump`) — the
  MASVS-STORAGE assessment is whether secrets *actually* use it vs. plist defaults.
- **`NSUserDefaults`** plist (`Preferences/<bundle-id>.plist`), app-container
  `Documents/`/`Library/` files, CoreData/SQLite stores, cached files outside the
  data-protection umbrella (`NSFileProtectionComplete` vs default) — the storage
  finding class (secrets in plaintext, weak protection class) mirrors
  `static-secrets.md`'s Android assessment.
- **App-group containers** shared with extensions/widgets — cross-boundary data the
  extension may mishandle.

## Limits

- No jailbreak, no decrypted IPA → static-only; `references/ios-dynamic.md` rungs R2/R3 don't apply
  (R3 needs macOS plus an app you may re-sign; which devices can be jailbroken: Step 0 there).
- macOS-bound steps (decryption, codesign/keychain GUI tooling) are operator-side;
  request them via the hand-back with the exact reason, not by approximating.
- iOS emulator/simulator binaries are x86/ARM Mac builds, not the shipped app —
  simulator testing is *not* testing the release artifact; note it explicitly if an
  engagement offers simulator builds.

## Next steps

- Decrypted binary and plists inventoried → `references/static-secrets.md` for secrets, crypto
  and storage.
- Decrypted IPA plus an operator-attached jailbroken device, or a re-signable app (rung R2/R3) → `references/ios-dynamic.md`;
  pinning and jailbreak-detection assessment → `references/frida-dynamic.md`; without a device
  the hand-back states static-only coverage.
- Local-auth, privacy and dependency checks → `references/masvs-auth-privacy-code.md`.
- API hosts and token shapes read from the binary seed the endpoint inventory for
  `skill_ref('web-api', 'recon')`.
