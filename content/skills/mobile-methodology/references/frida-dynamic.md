# Dynamic Analysis — Pinning, Detection Assessment, Traffic Capture (Android + iOS)

Operator-provisioned tools used here: check `command -v frida frida-ps frida-trace objection adb`. If a required tool is missing, hand back its exact prerequisite;
workers do not install it or build their own hook framework (`rules/core.md` §5). Other branches may continue without claiming the missing coverage.

Scope/ROE: this reference needs a device/emulator (operator prerequisite — see the SKILL prerequisites note; missing it = stop-and-surface that thread). On a client
device, attaching Frida, installing a proxy CA, and installing instrumented builds are `state-change` (`rules/core.md` §2); using an app-recovered credential against the
backend is `cred-use`. Lab/CTF emulators are yours.

The platform procedures — provisioning, spawn/attach, objection, component and storage exercises — live in `references/android-dynamic-setup-frida.md`, `references/android-dynamic-platform-resilience.md` and `references/ios-dynamic.md`.
This file owns the three cross-platform assessments that sit on top of them: pinning (MASVS-NETWORK), root/jailbreak/Frida detection (MASVS-RESILIENCE), and the traffic capture that feeds the web skills.

## Frida version facts

Frida 17 API changes and bridge handling: `references/android-dynamic-setup-frida.md` Step 3. The device server must match the pod client (`frida --version`). `objection -N` means network, `frida -N` means attach by identifier.

## SSL pinning bypass (MASVS-NETWORK enabler)

1. **Identify the stack and the pin** from the static pass:

   | Where it lives | Tell |
   |---|---|
   | Android Network Security Config | `res/xml/network_security_config.xml` with `<pin-set>` (declarative; defeated by editing the config in an owned build, not by hooks) |
   | OkHttp `CertificatePinner` | `CertificatePinner` / `certificatePinner(` in `jadx-out/`, `sha256/` strings |
   | Custom `X509TrustManager` / `HostnameVerifier` / `SSLContext.init` | `checkServerTrusted`, `HostnameVerifier`, `SSLContext` in `jadx-out/` |
   | TrustKit / Alamofire `ServerTrustManager` / AFNetworking `AFSecurityPolicy` / `URLSession didReceiveChallenge` | framework names in `Frameworks/`, strings, class dumps |
   | Flutter | `lib/*/libflutter.so`: Dart's own TLS stack ignores Java hooks and the system proxy; change the engine, not the app's Java ("Flutter" below) |
   | React Native / Xamarin / Unity | `libreactnativejni.so` + `assets/index.android.bundle` (pinning in JS or OkHttp); `libmonodroid.so` (managed callback); `libil2cpp.so` (native) |
   | Native library | `lib*.so` pinning with its own TLS: binary-methodology |

2. **Cheapest route first.** Owned/authorised build: add a network security config that trusts user CAs (`objection patchapk -s app.apk -N`, `references/android-dynamic-platform-resilience.md` step 6) — no runtime hook. Otherwise runtime:
   Android `android sslpinning disable` in objection (replaces `SSLContext.init` trust managers and `okhttp3.CertificatePinner.check`); iOS `ios sslpinning disable`
   (hooks NSURLSession/AFNetworking/NSURLConnection and SSL-Kill-Switch2-class paths). If those do not cover the stack, write the hook against the class the static pass found:

```js
// pin-bypass.js — authorised lab target; covers OkHttp3, SSLContext.init and Conscrypt chain verification
Java.perform(() => {
  try {
    const CP = Java.use('okhttp3.CertificatePinner');
    CP.check.overload('java.lang.String', 'java.util.List').implementation = function (h, c) { console.log('[pin] okhttp3 ' + h); };
    CP.check.overload('java.lang.String', '[Ljava.security.cert.Certificate;').implementation = function (h, c) { console.log('[pin] okhttp3[] ' + h); };
  } catch (e) { console.log('[pin] okhttp3 absent'); }

  const X509 = Java.use('javax.net.ssl.X509TrustManager');
  const SSLContext = Java.use('javax.net.ssl.SSLContext');
  const TrustAll = Java.registerClass({
    name: 'org.lab.TrustAll', implements: [X509],
    methods: {
      checkClientTrusted(chain, authType) {}, checkServerTrusted(chain, authType) {},
      getAcceptedIssuers() { return Java.array('java.security.cert.X509Certificate', []); }
    }
  });
  const init = SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
  init.implementation = function (km, tm, sr) { console.log('[pin] SSLContext.init -> trust-all'); init.call(this, km, [TrustAll.$new()], sr); };

  try {   // platform chain verification; the class path and signature vary by Android version: confirm with Java.enumerateLoadedClasses
    const TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TMI.verifyChain.implementation = function (chain, anchors, host, clientAuth, ocsp, sct) { return chain; };
  } catch (e) { console.log('[pin] conscrypt TrustManagerImpl not hookable here'); }
});
```

   Run `frida -U -f com.vendor.app -l pin-bypass.js` (spawn catches pins set during start-up).

   **Certificate Transparency looks like a pin.** An app targeting API 37 on Android 17 enforces CT by default (on
   Android 16 only if its config opts in with `<certificateTransparency enabled="true"/>`), so a proxy certificate in
   the system store, logged nowhere, fails TLS with no pin present. CT is not performed on connections that use custom
   trust anchors; an owned build can set `enabled="false"`; HTTP Toolkit's `android-system-certificate-injection.js`
   disables the system check at runtime. Android 17 also adds Encrypted Client Hello
   (`<domainEncryption mode="…">`, `enabled` by default): `required`, from 17 QPR2, fails closed where the TLS library
   has no ECH, again with no pin present.

3. **Verify**: the proxy shows decrypted requests for the pinned host. **Negative control**: the same host with the hook off fails with a TLS error — otherwise the host was never pinned.
4. **Assessment outcome**: bypass succeeded → capture proceeds and *the pinning control's failure mode is the finding* (single layer, hookable, no certificate re-validation, a debug flag, pinning absent on some hosts). Bypass failed after the identified
   classes are exhausted → record the control as working; static analysis plus cleartext channels carry the rest of the network testing. A pin-set that expired or never matched is its own finding (MASTG: "Expired Certificate Pins in the Network Security Configuration").
5. Proxy CA installation on a client device is `state-change`; captured credentials are evidence files (`rules/core.md` §7/§8).

### Flutter: replace the engine

- **Assumption:** Flutter's pinning needs hand-found offsets in `libflutter.so`.
- **Signal:** `lib/*/libflutter.so` and `libapp.so`, no OkHttp or TrustManager use for the API calls, nothing in the
  proxy.
- **Test:** on an authorised build and a test device, no root or CA install needed: `reflutter app.apk` (it asks for
  the proxy address), then `zipalign -P 16 -f 4 release.RE.apk aligned.apk && apksigner sign --ks test.jks aligned.apk`.
  Your signature differs, so the original must be uninstalled first and its local data goes with it. Engines up to
  Flutter 3.24 go to the address you typed; from 3.27 set the device proxy
  (`references/android-dynamic-setup-frida.md` step 2, reset it after). Turn on invisible proxying in the proxy. On iOS
  re-sign every framework (`Flutter.framework`, `App.framework`), then the app. A Shorebird app (`shorebird.yaml`)
  repacks for traffic, but dump it with reFlutter's `scripts/frida-dump.js` through Frida.
- **Proof:** the app's API requests decrypted in the proxy.
- **Not it:** silence is not pinning (check the proxy route for that Flutter version); a repacked iOS app crashing at
  start is an unsigned framework, not tamper detection; failed signature or attestation checks after repackaging are
  expected.
- `reflutter` (https://github.com/Impact-I/reFlutter) is not in the tool manifest: where absent, ask with
  `gate_request(kind="operator")` (`rules/core.md` §5).

## Root, jailbreak, emulator and Frida detection (MASVS-RESILIENCE)

Order of work: **inventory** the checks (static: `references/android.md` step 6, `references/ios.md`; runtime: probes visible with `frida-trace` — `references/ios-dynamic.md` step 5 lists the iOS commands; on Android the probes are `File.exists`/`Runtime.exec("su")`/
`PackageManager.getPackageInfo` calls visible with `android hooking watch`), then **neutralise one check at a time** to keep the app running (hook the boolean — `android root disable`, `ios jailbreak disable`, a targeted hook — or hide the indicator
on an owned emulator), then **record what the app did**: silent disable of features, a blocking dialog, a server-side flag, nothing.

- Native checks (JNI, packed code): `skill_ref('binary-methodology', 'dynamic-analysis')` for the debugger/anti-debug workflow.
- Frida/hook detection (port 27042, process/thread/maps names) is covered in `references/android-dynamic-platform-resilience.md` ("Assess, do not just defeat") and `references/ios-dynamic.md` step 5. Attestation (Play Integrity, App Attest) is verified server-side,
  so the question is what the backend checks, not whether a client hook "passes" it: `references/server-trust-signals.md`.
- Assessment: which layers existed, which failed and how, and how the app behaved when detection fired. The control's quality is the finding, not the bypass.

## Traffic capture (the bridge to the web skills)

Once pinning is bypassed and the proxy CA is trusted, capture the app's full API conversation to `/workspace/recon/`. The deliverable is the endpoint inventory: endpoints, methods, auth-header/token format,
request/response shapes — handed to `web-api` (`skill_ref('web-api', 'recon')`). Testing those endpoints (authz, business logic, injection) is the web skills' work; the mobile skill's network categories end at
"what the app sends and how it protects it". Pre-consent capture for MASVS-PRIVACY: `references/masvs-auth-privacy-code.md`.

## Next steps

- Provisioning and objection/Frida procedures → `references/android-dynamic-setup-frida.md` / `references/ios-dynamic.md`.
- Pin in native code with no exported verify symbol → `skill_ref('binary-methodology', 'static-analysis')`.
- Desktop twin of the client (Electron, Java, .NET) → `skill_ref('thick-client-methodology', 'desktop-pinning')`.
- Captured endpoints → `skill_ref('web-api', 'recon')`.
