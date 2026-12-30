# iOS Dynamic Testing — Provisioning Rungs, Frida/objection, Decryption, Keychain, Backups

Operator-provisioned tools used here: check `command -v frida frida-ps frida-trace objection`; macOS-side `command -v codesign xcrun`;
`command -v idevicebackup2 ideviceinstaller` (libimobiledevice), `command -v bagbak`, `command -v rabin2`, `command -v sqlite3`. If a required tool or
device is missing, hand back its exact prerequisite; workers do not install it or improvise around it (`rules/core.md` §5, §7).
Other branches may continue without claiming the missing coverage.

Scope/ROE: the iOS device, its jailbreak, the signing identity and the provisioning profile are **operator-provided**; a Linux pod cannot jailbreak
a device, sign for Apple's platform, or obtain FairPlay decryption.
Everything on a client-owned device is `state-change` (installing, attaching Frida, taking a backup of a user's data); a backup contains a person's data,
so keep it on the pod under `/workspace/evidence/` and delete it after analysis. Decrypt an App Store binary only for an app the engagement covers;
the cleanest input is a decrypted/ad-hoc/debug IPA supplied by the client from their own build.

State the rung you stand on in the first line of the evidence file.

## Step 0 — pick the rung

| Rung | Needs | Gives | Cannot |
|---|---|---|---|
| **R1 Static only** | IPA (decrypted for disassembly), pod | `references/ios.md` static lane | any runtime result |
| **R2 Jailbroken device, injected frida-server** | operator-provided jailbroken device, matching `frida-server`, USB | whole-device Frida, `objection --name <bundle>`, keychain dump, runtime bypasses, `bagbak` decryption | stock-device testing; note jailbroken ≠ shipped environment |
| **R3 Non-jailbroken, app you may re-sign** | macOS + Xcode or a signing identity/provisioning profile; IPA you may modify, or a debug build | `objection patchipa` gadget embed, or Frida's automatic gadget injection for **debuggable** (`get-task-allow`) apps | testing an unmodified App Store build; the re-signed app fails its own integrity/attestation by design |
| **R4 Simulator** | macOS, Xcode | quick UI/logic checks | not the release artifact (different binary, no real keychain/DataProtection/Secure Enclave behaviour); say so |

No device and no decrypted IPA: R1, and every dynamic MASVS item is reported untested.

**Whether R2 exists depends on the device.** Dopamine covers every device on iOS 15.0–17.3.1, and A13 and older on
17.4–18.7.1 and 26.0–26.0.1; palera1n covers A8–A11 from iOS 15.0. A14 and newer past 17.3.1, and iOS 27, have no
jailbreak in either. Get the model and iOS version first; on an uncovered device ask for another one, else plan R3 or
R1 (as of December 2026).

## Step 1 — R2: provision Frida and prove it works

1. On the jailbroken device install the Frida package for **that** jailbreak flavour (rootful vs rootless) from the Frida repository (`https://build.frida.re`)
   through the jailbreak's package manager. The server version must match the pod client (`frida --version`).
2. From the pod (USB reaches the device via usbmuxd): 
```bash
frida-ps -Uai                                      # installed apps with bundle identifiers; the target must be listed
frida-trace -U -i "CCCryptorCreate*" -N com.vendor.app   # smoke test: crypto calls flow while you use the app
objection --name com.vendor.app start               # attach (--spawn to launch first); iOS: -n is name or bundle id
```
Completion criterion: the target bundle id is listed by `frida-ps -Uai` and the trace prints. Failure triage: no device listed → trust prompt/usbmuxd on the pod side;
version/protocol mismatch → align `frida` and the package; spawn kills the app → attach instead of spawn and look for the early check.

## Step 2 — decrypt for static work, only where authorised

```bash
bagbak -l                                          # list installed apps (needs frida-server on the device)
bagbak com.vendor.app                              # writes com.vendor.app-<version>.ipa with all binaries decrypted
bagbak com.vendor.app main                         # main binary only; modes: all (default), main, extensions, binaries
```
bagbak 5 needs frida 17; with a frida-server 16 ask the operator for `bagbak@4`. It runs the app to dump it, so an app with
runtime protections can resist; the author marks the approach deprecated in favour of `mremap_encrypted`-based tools (UnFairPlay, unfaird). Prefer a client-supplied
decrypted IPA; on a decrypted IPA the static lane is `references/ios.md`.

## Step 3 — objection on iOS, the packaged exercises

| Goal | In the REPL |
|---|---|
| Container paths | `env`, `ls`, `cd`, `file download <remote> <local>` |
| Preferences/cookies/plists | `ios nsuserdefaults get`, `ios cookies get`, `ios plist cat <file.plist>`, `ios nsurlcredentialstorage dump` |
| SQLite stores | `sqlite connect <db>`, `sqlite execute schema`, `sqlite execute query select * from <table>;` |
| Keychain (the app's own items) | `ios keychain dump --json kc.json` (`--smart` decodes values; the JSON includes `dataHex`) |
| Binary and frameworks | `ios info binary`, `ios bundles list_frameworks` |
| Clipboard | `ios pasteboard monitor` |
| Pinning, jailbreak, biometrics | `ios sslpinning disable`, `ios jailbreak disable`, `ios ui biometrics_bypass` (see assessment rules in `references/frida-dynamic.md`) |
| Crypto calls | `ios monitor crypto` |
| Hook a method | `ios hooking watch '-[ClassName method:]' --dump-args --dump-return` |

(`help <command>` inside the REPL is the authority for argument forms.) Keychain dump output is an evidence file: `record_cred` with the file reference, never the values in notes.
The assessment question is MASVS-STORAGE: is the secret in the keychain, under which `kSecAttrAccessible` class (`…WhenUnlockedThisDeviceOnly`
vs `…Always`, deprecated), and is anything sensitive still in `NSUserDefaults`/`Documents`/`Library/Caches` at default protection (`ls` shows the `NSFileProtection` class per file).

## Step 4 — R3: instrument an app you may re-sign

```bash
objection patchipa --source app.ipa --codesign-signature <identity> --provision-file dev.mobileprovision   # macOS: uses codesign
ideviceinstaller -i app-patched.ipa                  # or Xcode / `xcrun devicectl device install app --device <udid> App.app`
objection --name Gadget start                       # or the app's name: the patched app waits for a client
```
Other route (your own debug build, or a client dev build): a **debuggable** app (`get-task-allow`) on a device with the Developer Disk Image mounted is instrumented by Frida
directly — iOS 13 or newer, gadget cached in `~/.cache/frida/gadget-ios.dylib`. A paid-account signature, a development profile that lists the device, and
the re-signing itself are operator-side; the app's original entitlements (associated domains, keychain groups) may be dropped by re-signing, which changes the behaviour you observe: record it.

## Step 5 — jailbreak-detection inventory by observation, not just bypass (MASVS-RESILIENCE)

First measure what the app probes: `frida-trace -U -N com.vendor.app -m '-[NSFileManager fileExistsAtPath:]' -m '-[UIApplication canOpenURL:]' -i stat -i access`
prints each path/URL the app checks (`/Applications/Cydia.app`, `/private/var/lib/apt`, `cydia://`, `/bin/bash`), the clearest listing of the detection set.
Common classes: file-path probes, URL-scheme probes, writability of `/private`, `fork()`/`posix_spawn` success, dyld image-list scans (substrate, frida), `ptrace(PT_DENY_ATTACH)`, environment variable checks.
Then `ios jailbreak disable` (or a targeted hook) and re-run; record per control: client-only versus a server-verified signal, and the app's behaviour on detection. As on Android, the finding is the
quality and placement of the control (`references/android-dynamic-platform-resilience.md`, resilience section); attestation on iOS (App Attest/DeviceCheck) is verified by your backend, so report whether the server enforces it, do not forge it.

## Step 6 — backups as a storage lens (R2/R3 device, user data: keep local)

```bash
idevicebackup2 encryption on '<test-password>'      # encrypted backups include keychain items that are not ThisDeviceOnly; check --help for the exact subcommands on your build
idevicebackup2 backup --full /workspace/tmp/ios-bk  # full backup of the test device
sqlite3 /workspace/tmp/ios-bk/<UDID>/Manifest.db "select fileID,domain,relativePath from Files where domain like 'AppDomain-com.vendor.app%';"
```
`Manifest.db` maps hashed file names to app-domain paths; look at what of the app's data is backup-eligible (it should exclude tokens/caches — `isExcludedFromBackup` set) and whether secrets sit in
the backed-up files. The assessment compares *what is in the backup* with the app's protection claims. Delete the backup after the evidence file is written; record the deletion.

## Step 7 — data and actions reachable without unlocking the app

- **Assumption:** the app's data and actions appear only once the app is open and unlocked.
- **Signal:** `AppIntents` types, entities and shortcuts that set no `authenticationPolicy` (the
  default runs without authentication, locked device included); `NSUserActivity` and
  `CSSearchableItemAttributeSet` carrying names, amounts or message text; widgets, Controls, Live Activities.
- **Test:** on a test device holding canary data, lock it, then search Spotlight for the canary and invoke the app's
  intents through Siri, Shortcuts, a Control or a widget, a read-only one first. These are taps on the device: ask the
  operator for them and the screenshots with `gate_request(kind="operator")`. No jailbreak is needed.
- **Proof:** the canary on the locked screen, or the intent's action done without a passcode.
- **Not it:** generic text in place of the data, or the system asking to unlock first.
- **Siblings:** notification content, the backgrounding snapshot, extensions sharing an app group.

## Evidence and cleanup

`/workspace/evidence/`: rung, device model and iOS version, jailbreak flavour (as given by the operator), Frida/objection versions, command transcripts, keychain JSON (evidence file), `Manifest.db` query output. Cleanup: remove
the instrumented app, remove Frida from the device only if the operator asks (it is theirs), delete backups, record each step with `record_cleanup`.

## Next steps

- Decrypted IPA → static lane: `references/ios.md` and `references/static-secrets.md`.
- Pinning failure under `ios sslpinning disable` → `references/frida-dynamic.md` pinning section.
- Biometric, token and PIN checks → `references/masvs-auth-privacy-code.md`.
- ObjC/Swift binary reverse work → `skill_ref('binary-methodology', 'static-analysis')`; `rabin2 -c <binary>` lists Objective-C classes on a Linux pod.
- Captured API traffic → `skill_ref('web-api', 'recon')`.
