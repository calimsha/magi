# Android Dynamic Testing — Provisioning, Frida/objection Procedure, Platform & Storage Exercises

Operator-provisioned tools used here: check `command -v adb frida frida-ps frida-trace objection apktool aapt zipalign apksigner keytool`
(on the pod the full set is Frida + objection + the Android SDK build tools). If a required tool is missing, hand back its exact
prerequisite; workers do not install it (`rules/core.md` §5). Other branches may continue without claiming the missing coverage.

Scope/ROE: a lab/CTF emulator is yours. A client's device, or any device the operator did not provide for this test, is
`state-change` for installing, setting a proxy/CA, starting `frida-server` or installing an instrumented build; credentials
provisioned with the app are `cred-use` (`rules/core.md` §2). Repackaging (gadget route) modifies the artifact: only for
an app the engagement covers, install only on a test device, never distribute. Where the app enforces device or
store integrity (root/emulator detection, Play Integrity), assess whether the control exists and where it is enforced; the
procedure here is a test enabler on an authorised device, not a way around a provider's safeguards on devices or accounts you are not authorised to test.

## Step 0 — choose the device path (record the choice in the evidence file)

| Situation | Path |
|---|---|
| Emulator you control, AVD image labelled **Google APIs** (not "Google Play") | **A — rooted emulator**: `adb root` works (userdebug build), `frida-server` runs as root, system CA store is remountable |
| Production/"Google Play" image or an unrooted physical device, app in scope for modification | **B — gadget repackaging**: `objection patchapk` embeds `frida-gadget`; app must be re-signed |
| Operator-provided rooted physical device | A, with `su -c '...'` where `adb root` is refused |
| Client's device | stop and surface a `state-change` request (device, what will be installed, how it is reverted) before A or B |
| Nothing attached | static work first, then ask with `gate_request(kind="operator")` ("rooted device/emulator attached via adb") |

Before choosing, ask whether Advanced Protection is on (Android 16 and later): it blocks sideloading, and on 17 restricts
USB data, so a refused install says nothing about the app. On a device with 16 KB memory pages, repackaged native libraries
and the gadget must be 16 KB aligned: use current builds.

## Step 1 — provision, then prove the instrumentation works before touching the app

```bash
adb devices -l                                        # one device, state "device"
adb shell getprop ro.product.cpu.abi                  # arm64-v8a / x86_64 / armeabi-v7a: choose the matching frida-server
frida --version                                       # client version; the server must be the same version. Android 15/16 need 17.x (16.x kills system_server)
# download frida-server-<same version>-android-<abi>.xz from the Frida GitHub releases (operator-provisioned artifact), then:
unxz frida-server-*-android-arm64.xz
adb root                                              # path A; on "adbd cannot run as root in production builds" use su -c below
adb push frida-server-*-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server &"            # or: adb shell "su -c '/data/local/tmp/frida-server &'"
frida-ps -Uai                                         # -U USB device, -a applications, -i installed: the target package must be listed
frida-trace -U -i open -N com.android.settings        # smoke test: open() calls flow while you use the Settings app
```

Completion criterion: `frida-ps -Uai` lists the target and the smoke test prints events.
Failures that are provisioning, not findings:

| Symptom | Cause / fix |
|---|---|
| `adbd cannot run as root in production builds` | not a userdebug image: switch to a Google APIs AVD, or run the server via `su -c` on a rooted device |
| `Failed to spawn: unable to find …`, server exits at once | wrong ABI binary, not executable, or not started as root; check with `adb shell ps -A` for a `frida-server` line |
| `unable to connect to remote frida-server` / protocol error | client/server version mismatch: align versions (`pip` the same `frida` as the server, or fetch the matching server) |
| App dies on spawn with the server running | a detection or early check: attach after start (`-n`/`-N`) instead of `-f`, then assess the detection (`references/android-dynamic-platform-resilience.md` § Assess, do not just defeat) |
| Pre-17 Frida scripts throw `Module.findExportByName is not a function` / `Java is not defined` | Frida 17 changed the API, see Step 3 |

## Step 2 — route the app's traffic to the pod proxy

```bash
adb shell settings put global http_proxy <pod-ip>:8080        # device-wide HTTP proxy (reset: adb shell settings put global http_proxy :0)
```

The CA is the part that varies. Android 7+ apps trust only system CAs unless their Network Security Config adds user CAs;
From Android 14 system roots are in an updatable Conscrypt APEX, so "copy the cert into
`/system/etc/security/cacerts`" does not stick by itself (use the mount-over approach for rooted lab devices).
An app can also enforce Certificate Transparency, which a system-store proxy CA fails with no pin present
(`references/frida-dynamic.md`, pinning).
Pick by device path:
- **Owned/debug build or path B**: `objection patchapk -s app.apk -N` adds a network security config trusting user CAs, then install the CA as a user cert.
- **Rooted emulator (path A)**: install the CA in the system store the way the Android version requires (read the current guide for that API level; do not reuse a pre-14 recipe on 14+).
- **App still refuses** → certificate pinning: `references/frida-dynamic.md` pinning section.

## Step 3 — Frida scripting that works on current Frida

Frida 17 stopped bundling the language bridges and removed legacy static APIs:
- `frida -U -f <package> -l hook.js` and `frida-trace` (frida-tools 14 and later) bake the Java/ObjC/Swift bridges in, so a plain `.js`
  loaded with `-l` can use `Java.perform(...)` as before. frida-tools 14 spawns and resumes automatically (`--pause` leaves it paused; older tools needed `--no-pause`: check `frida --help | grep -i pause`).
- Gadget `script` mode and your own compiled agents are not given the bridges: `import Java from 'frida-java-bridge'` and bundle with `frida-compile`.
- Gone in 17: `Module.findExportByName/getExportByName/getBaseAddress` and `Memory.readU32`-style calls. Use `Process.getModuleByName('libc.so').getExportByName('open')`,
  `Module.getGlobalExportByName('open')`, `ptr.readU32()`.

```js
// hook.js — log a method, show arguments, and force a boolean verdict (owned fixture or authorised target)
Java.perform(() => {
  const Check = Java.use('com.vendor.app.security.RootCheck');       // class name from the jadx inventory
  Check.isRooted.implementation = function () {
    const real = this.isRooted();                                      // call through, record the real answer
    console.log('[isRooted] original=' + real + ' -> false');
    return false;
  };
  const Auth = Java.use('com.vendor.app.auth.Session');
  Auth.setToken.overload('java.lang.String').implementation = function (t) {
    console.log('[setToken] length=' + t.length);                      // log shape/length, never the token value into notes
    return this.setToken(t);
  };
});
```

Run: `frida -U -f com.vendor.app -l hook.js` (spawn: catches early checks) or `frida -U -n com.vendor.app -l hook.js` (attach to a running process).
List what to hook from the running app: `Java.enumerateLoadedClasses({ onMatch(n){ if (n.includes('vendor')) console.log(n); }, onComplete(){} })`,
or `frida-trace -U -f com.vendor.app -j 'com.vendor.app.security.*!*'` (`-j` = Java `class!method` glob; auto-generates handler stubs under `__handlers__/`).
Write hooks from the **static inventory** (`references/android.md` reading order): every located check becomes one hook; the 80% case is a boolean method.

## Step 4 — objection, the packaged loader (version 1.12.x; global options precede the subcommand)

```bash
objection --name com.vendor.app start                                  # attach; -N is *network* in objection (unlike frida -N)
objection --spawn --name com.vendor.app start --startup-command 'android sslpinning disable'
objection --name com.vendor.app start --file-commands recon.txt        # run a command file first
```

| Goal | In the REPL |
|---|---|
| App directories and files | `env`, `ls`, `cd <dir>`, `file download <remote> <local>`, `sqlite connect <db>` then `sqlite execute query select * from <table>;` |
| What the app exposes | `android hooking list activities` / `services` / `receivers`, `android hooking get current_activity` |
| Find code to hook | `android hooking search 'com.vendor*!*'`, `android hooking list class_methods <class>` |
| Watch a method | `android hooking watch 'com.vendor.app.Api!login' --dump-args --dump-return --dump-backtrace` (pattern = a class, a wildcard, or `class!method`) |
| Force a boolean | `android hooking set return_value 'com.vendor.app.RootCheck.isRooted' false` (boolean-returning methods only; the REPL's `help android hooking set return_value` gives the exact class/overload form) |
| Pinning / root checks | `android sslpinning disable`, `android root disable` (see assessment rules in `references/frida-dynamic.md`) |
| Keystore | `android keystore list`, `android keystore detail`, `android keystore watch` |
| Launch an activity | `android intent launch_activity com.vendor.app.SecretActivity` (adds `NEW_TASK`) |
| Clipboard / screenshots | `android clipboard monitor`, `android ui FLAG_SECURE false` (crashes some 32-bit targets) |
| Memory | `memory list modules`, `memory search '<string>' --string` |

If a command name differs on your build, `objection start --help`, then the REPL's `help <command>` is the authority. Treat every
objection bypass as an *enabler*: record which method it hooked and whether the app reacted.

Platform and storage exercises, rootless path and resilience assessment (Steps 5–6): `skill_ref('mobile-methodology', 'android-dynamic-platform-resilience')`.
