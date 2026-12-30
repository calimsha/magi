# Android Dynamic Testing — Platform & Storage Exercises, Rootless Path, Resilience Assessment

Steps 5–6, detection assessment (MASVS-RESILIENCE), evidence/cleanup and next steps; device choice, provisioning, proxy routing, Frida and objection (Steps 0–4) are in `skill_ref('mobile-methodology', 'android-dynamic-setup-frida')`.

## Step 5 — platform and storage exercises, each with its control

Run each against the target package `PKG`, **as the adb shell user, not root** (a root-run `am start` can start non-exported components and would prove nothing about export). A row is complete when the **positive result** and its **negative control** are both recorded.

| Surface | Procedure | Control |
|---|---|---|
| Exported activity | `adb shell am start -n PKG/.SecretActivity --es key value` (`--ei` int, `--ez` bool, `-a ACTION -d URI`); watch `adb logcat --pid=$(adb shell pidof -s PKG)` | the same call to a non-exported twin must be refused (`SecurityException` / "not exported") |
| Deep link | `adb shell am start -W -a android.intent.action.VIEW -d "myapp://x?next=https://attacker.test" PKG` | a link with a different/invalid host or missing parameter is rejected or ignored |
| Receiver / service | `adb shell am broadcast -a ACTION -n PKG/.Receiver --es k v`; `adb shell am startservice -n PKG/.Svc` (`start-foreground-service` on API 26+) | permission-protected receiver refuses an unprivileged sender |
| Content provider | `adb shell content query --uri content://AUTH/path --projection '_id:name' --where "1=1"`; SQLi probe in `--where`; path traversal against file providers (`content read --uri …`) | a protected provider returns a permission error |
| WebView | load the attacker-controlled URL via the deep link; check the JS bridge from the page (`Android.method()`), file URL access | URL allow-list rejects off-origin loads |
| Local storage | rooted: `adb shell "su -c 'tar -C /data/data/PKG -cf - .'" > app-data.tar` (path A: `adb root` then `adb pull /data/data/PKG`); debuggable app: `adb shell run-as PKG cat shared_prefs/x.xml`; then `sqlite3`/`jq`/`xmllint` locally | the secret is Keystore-backed/encrypted → record "control working" |
| Logs | `adb logcat -d --pid=$(adb shell pidof -s PKG)` filtered for `token`, `password`, `bearer` after a login | no sensitive values in release logs |
| Backup | `allowBackup`/`dataExtractionRules`/`fullBackupContent` from the manifest; `adb backup` **excludes app data for apps targeting Android 12+ unless `android:debuggable=true`**, so a missing extraction proves nothing there: review the manifest rules and test data-transfer on a ≤ API 30 target | the exclusion rules cover token/DB files |
| Screenshots / recents | `adb exec-out screencap -p > s.png` on a sensitive screen; recents thumbnail; `android ui FLAG_SECURE` state | `FLAG_SECURE`/`setRecentsScreenshotEnabled(false)` makes capture blank |
| Clipboard | `android clipboard monitor`, copy a secret field | sensitive fields mark content sensitive / disable copy |

High-rate probing of every exported component is a `noise` gate item on a live environment. Record each tested component in the evidence
file with the exact command and the observed result; untested exported components are listed as untested.

## Step 6 — path B: instrument without root (owned or authorised app only)

```bash
objection patchapk -s app.apk -N                  # embeds frida-gadget, adds network security config; add -d to set android:debuggable
adb install app.objection.apk                    # uninstall the original first: the signature changed
objection --name Gadget start                    # the patched app waits for a client; default gadget listens on 127.0.0.1:27042
```
Notes: patchapk rebuilds with apktool and re-signs with an objection debug key, so (1) **signature checks, app-link verification,
Play Integrity/backend attestation and license checks fail by design**: record the failure as expected, not as a finding;
(2) split APKs (`.apks`/`.xapk`/AAB-derived) need the base split patched and the whole set installed with `adb install-multiple`;
(3) manual alternative: unpack with apktool, add `lib/<abi>/libgadget.so` (+ `libgadget.config.so`, required naming for non-debuggable apps) and a
`System.loadLibrary("gadget")` smali call in the launcher activity, rebuild, `zipalign -P 16 -f 4`, sign with `apksigner sign --ks test.jks`. Gadget config
can `script`-load a file or `listen` on another port; gadget `interaction.type: script` needs bridges bundled (Step 3).

## Assess, do not just defeat: Frida/root/emulator detection (MASVS-RESILIENCE)

Hook-and-continue is the enabler; the finding is the *quality* of the controls. Inventory by reading the decompiled checks
(`references/android.md` step 6) and observing at runtime: probing TCP 27042, scanning for a `frida-server` process or a `/proc/self/maps` entry for `frida-agent`/`gadget`,
named threads (`gum-js-loop`, `gmain`, `gdbus`), root-binary and Magisk-package checks, emulator build properties, Play Integrity requests
(`MEETS_BASIC_INTEGRITY`/`MEETS_DEVICE_INTEGRITY`/`MEETS_STRONG_INTEGRITY` device verdicts, beside app and licence
verdicts and optional ones such as `appAccessRiskVerdict`, `playProtectVerdict` and `recentDeviceActivity`; what the
server must check: `references/server-trust-signals.md`). Record per control: where it runs (client only vs
server-verified), what the app does on detection (silent, degraded, block), and whether a single hook defeats it. Renaming `frida-server`, moving it, or naming the
gadget file differently is acceptable on an authorised lab device to keep a test running; a **Play Integrity verdict is verified by your
backend, not the client**: do not attempt to forge one, and report "attestation enforced server-side; not bypassed" if that is what you saw. MASTG tests for these controls are
the "Runtime Use of … Detection Techniques" series.

## Evidence and cleanup

`/workspace/evidence/`: the device path chosen, versions (`frida --version`, objection, Android build), each command with output, the proxy/CA state, extracted storage
(as evidence files, not pasted values). Cleanup on a lab/authorised device: `adb shell settings put global http_proxy :0`, stop and delete
`/data/local/tmp/frida-server`, uninstall patched APKs, remove test CAs; record each step with `record_cleanup`.

## Next steps

- App rejects the proxy CA → pinning: `references/frida-dynamic.md`.
- Auth, biometric and token-handling checks → `references/masvs-auth-privacy-code.md`.
- Manifest/component review driving Step 5 → `references/android.md`.
- Native `.so` check that Java hooks do not reach → `skill_ref('binary-methodology', 'static-analysis')`, `skill_ref('binary-methodology', 'platform-variants')` for arm64.
- Captured API traffic → `skill_ref('web-api', 'recon')`.
