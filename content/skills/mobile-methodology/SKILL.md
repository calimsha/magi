---
name: mobile-methodology
description: "Android and iOS apps: APK and IPA review, Frida, pinning, storage, and what the backend checks (Play Integrity, App Attest, passkeys, Telegram initData). Aligned to OWASP MASVS/MASTG — static analysis (apktool/jadx APK unpacking, AndroidManifest review for exported components/debuggable/allowBackup/network security config, hardcoded secrets, MobSF if installed), dynamic analysis (Frida/objection hooking, SSL pinning bypass, root/jailbreak detection bypass, intent/deep-link testing, WebView misconfiguration), local storage review (SharedPreferences, SQLite, Keychain/Android Keystore), MASVS-AUTH/PRIVACY/CODE procedures (biometric event- vs crypto-bound, OAuth/PKCE, pre-consent SDK traffic, dependency and hardening inventory), and backend API testing hand-off. Use when the target is a mobile app (APK/XAPK/ABB, decrypted IPA) on an authorized engagement, lab, or CTF — covers storage, crypto, auth, IPC, network, anti-tampering MASVS categories; device/emulator setup is operator-s…"
cwe: [CWE-294, CWE-295, CWE-312, CWE-327, CWE-347, CWE-798, CWE-926]
---

# Mobile Methodology — Android & iOS App Testing

**Routing**: this skill owns the *app artifact and its on-device behavior*, structured by
MASVS v2 categories (STORAGE, CRYPTO, AUTH, NETWORK, PLATFORM/IPC, CODE, RESILIENCE, PRIVACY). The
backend the app talks to is a web surface (`web-api`/`web-methodology`), including authz and business-logic
findings made through the app. Native-library reversing (JNI, packed native code) → `binary-methodology`.

**Prerequisites (operator-side, not pod work)**: a rooted Android device or emulator, or
a jailbroken iOS device, plus `adb`/iOS tooling access through the pod are *operator
setup*. The worker needs: the app artifact (APK in `/workspace`, or a decrypted IPA on a
macOS build host), and a reachable device. What to do when a prerequisite is missing:
static analysis of the artifact proceeds regardless; for everything dynamic, stop that
thread and, once the static work is done, ask for the exact missing prerequisite with
`gate_request(kind="operator")` ("rooted device/emulator attached via adb for dynamic MASVS-PLATFORM work",
`rules/core.md` §7); do not improvise around it.

**iOS limits**: `references/ios-dynamic.md` defines four rungs — static only (R1), a
jailbroken device the operator provides (R2), a non-jailbroken app you may re-sign (R3, macOS + signing identity),
and the simulator (R4, not the release artifact). Without a jailbroken device, a re-signable build, or a decrypted
IPA, iOS dynamic work is unavailable (no Frida on an unmodified App Store build, no keychain dump,
no runtime bypass). Decrypting an App Store IPA needs the device-side FairPlay key (a jailbroken device, or the client
supplying a decrypted/ad-hoc build, the cleanest route); the Linux pod cannot jailbreak, sign for
Apple, or decrypt. A jailbreak exists only for some chips and iOS versions (`references/ios-dynamic.md` Step 0): ask
for the device model and version before planning on one. State the rung reached in the first line of the evidence file.

## Method (MASVS-ordered)

1. **Unpack and map the artifact** (`references/android.md` / `references/ios.md`):
   `apktool`/`jadx` for Android; decrypted-IPA layout for iOS. Manifest review (Android:
   exported components, `debuggable`, `allowBackup`, network security config) is the
   platform-attack-surface inventory and comes first.
2. **Static pass** (`references/static-secrets.md`, both platforms): hardcoded secrets,
   API keys, crypto misuse, client-side checks — MASVS-CRYPTO/STORAGE overlap.
3. **Dynamic pass** (device/emulator required; Android: `references/android-dynamic-setup-frida.md` then `references/android-dynamic-platform-resilience.md`, iOS:
   `references/ios-dynamic.md`, pinning/detection assessment: `references/frida-dynamic.md`): provision and prove
   Frida, then hooking, pinning bypass, root/jailbreak detection assessment, deep-link and IPC exercise, WebView
   runtime behaviour — MASVS-NETWORK/PLATFORM/RESILIENCE.
4. **Storage, auth, privacy and code hygiene** (`references/static-secrets.md` for storage and crypto;
   `references/masvs-auth-privacy-code.md` for local authentication, OAuth/token handling, SDK data flows and
   dependency/build checks) — dynamic confirmation through the platform dynamic references.
5. **Backend through the app** — capture the app's API traffic (proxy on the pod; the
   device routes through it), then hand the captured endpoint inventory to
   `web-api`/`web-methodology`. Findings there are the web skills' findings.

## Using the references

| Area | Reference |
|---|---|
| Android: apktool/jadx workflow, manifest review, MASVS-PLATFORM component/intent/PendingIntent/provider/overlay review; an app that parses `intent:` links or forwards an intent; code outside the DEX (Flutter, Hermes, Expo updates, mini-programs, a Kotlin Multiplatform module: `io.ktor`, `kotlinx.*`) | `references/android.md` |
| iOS: artifact reality (decrypted IPA, macOS tooling), plist, entitlements, MASVS-PLATFORM review, keychain; Kotlin Multiplatform framework symbols | `references/ios.md` |
| Both platforms: hardcoded secrets, crypto and storage categories (clipboard, keyboard, logs, backups), client-side checks, MobSF triage | `references/static-secrets.md` |
| Android dynamic: emulator/device provisioning, frida-server, proxy routing, Frida 17 scripting, objection | `references/android-dynamic-setup-frida.md` |
| Android dynamic: component/storage exercises, gadget repackaging, resilience assessment | `references/android-dynamic-platform-resilience.md` |
| iOS dynamic: rungs and provisioning, bagbak decryption, objection keychain/plist/cookies, gadget re-signing, jailbreak-detection inventory, backups, data and actions reachable on a locked device (App Intents, widgets) | `references/ios-dynamic.md` |
| Both platforms: traffic missing from the proxy or its certificate refused; pinning bypass assessment (Flutter, Certificate Transparency), root/jailbreak/Frida detection assessment, traffic capture | `references/frida-dynamic.md` |
| Open when a request carries an integrity or attestation token, the app offers passkeys, or it is a mini-app sending signed launch data: what the backend must check | `references/server-trust-signals.md` |
| Open when the app runs a model that reads outside content and can call functions, or an agent drives the device's screen | `references/on-device-ai.md` |
| MASVS-AUTH (biometric event-/crypto-bound, PIN, OAuth/PKCE), MASVS-PRIVACY (SDK inventory, pre-consent traffic), MASVS-CODE (platform floor, dependencies, hardening, error handling) | `references/masvs-auth-privacy-code.md` |

## Method notes

- **Resilience controls are an assessment category**: bypassing
  root/jailbreak detection (MASVS-RESILIENCE) and pinning (MASVS-NETWORK) is *test enabler*
  work — the finding is whether the controls exist and how they fail.
- **MASVS mapping is conditional**: map findings to MASVS only when the engagement asks for
  it; untested categories are reported as untested, with no compliance claim. Where each category
  is tested: STORAGE `references/static-secrets.md` + the exercises in the dynamic references;
  CRYPTO `references/static-secrets.md`; NETWORK `references/frida-dynamic.md`; PLATFORM
  `references/android.md` / `references/ios.md` exercised through `references/android-dynamic-platform-resilience.md` /
  `references/ios-dynamic.md`; AUTH, PRIVACY and CODE `references/masvs-auth-privacy-code.md`
  (native library reversing stays `skill_ref('binary-methodology', 'static-analysis')`); RESILIENCE the detection
  and attestation assessment in `references/frida-dynamic.md`. Backend authorization and session verdicts
  belong to the web skills even when the trigger was found through the app. Report the device path
  (rooted emulator / gadget / jailbroken / static only) alongside each category's status.
- **The emulator is not the user's device**: a lab/CTF emulator is free-range; a client
  engagement's device fleet belongs to the client — anything on it (installing,
  configuring the proxy CA, attaching Frida) is `state-change` (`rules/core.md` §2),
  and `cred-use` applies to credentials provisioned with the app.
- **Secrets are evidence files** (`rules/core.md` §7/§8): extracted keys, tokens, and
  storage dumps go to `/workspace/evidence/` with `record_cred` references — values never
  in notes.
- **Tools are "if installed"**: verify with `command -v apktool`, `command -v jadx`,
  `command -v frida`, etc. before planning. Exegol's `mobsf` is a zsh alias; exec/jobs
  use `/opt/tools/MobSF/venv/bin/mobsf` after `test -x` on that path. Missing tool →
  stop-and-surface (`rules/core.md` §5).
- **Mass export/deep-link probing** (fuzzing every exported component at high rate) is a
  `noise` gate item on a live environment (`rules/core.md` §2).

## Tools

Android: `apktool`, `jadx`, `aapt`, `apksigner`/`zipalign`, `adb`, Frida + objection (if
installed), MobSF (if installed — `references/static-secrets.md` shows the REST triage), Burp/ZAP on the pod. iOS: Frida + objection with an operator-provided
device, `bagbak` (deprecated by its author), libimobiledevice (`idevicebackup2`), macOS-bound signing/`codesign`; on the pod `rabin2`, `plistlib`
and Ghidra read a decrypted IPA (`ios.md`). Storage:
`sqlite3`, `jq`, plist parsers. Native libraries inside APKs: `binary-methodology`.

## Next steps

API traffic captured → `web-api` (endpoint recon: `skill_ref('web-api', 'recon')`),
then the matching `web-*` technique skills; overall WSTG mapping → `web-methodology`.
Native `.so` reversing (JNI, packed checkers) → `binary-methodology`
(`skill_ref('binary-methodology', 'static-analysis')`). A thick Electron/desktop sibling
of the app → `thick-client-methodology`. Source recovered (app repo, JS bundles) →
`code-audit-methodology`. Cloud backends (Firebase-style API keys in the app) →
`cloud-gcp-methodology` (`skill_ref('cloud-gcp-methodology', 'firebase-dataml')`).
