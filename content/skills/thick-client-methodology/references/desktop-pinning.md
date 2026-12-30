# Desktop Certificate Pinning & Trust — Electron, Java, .NET, Native TLS Stacks

Operator-provisioned tools used here: check `command -v mitmdump`, `command -v tshark`, `command -v frida`,
`command -v keytool`, `command -v certutil`; `asar` is `/opt/tools/triliumnext/node_modules/.bin/asar`. If a required tool is missing, hand back its exact
prerequisite; workers do not install it (`rules/core.md` §5). Other branches may continue without claiming the missing coverage.

Scope/ROE: every step here runs on the **pod copy** or an owned VM of the app. Installing the proxy CA, setting
trust-store variables or attaching Frida on the *target host* is `state-change`; an interception that also covers real users'
traffic needs operator sign-off (`references/traffic.md` gate pointers). Mobile apps have their own owner
(`skill_ref('mobile-methodology', 'frida-dynamic')`); this reference is the desktop owner that `references/traffic.md`
step 2 hands off to.

Pinning protects a desktop client against a hostile network or a rogue/inspection CA, not a local administrator. The deliverable is the **endpoint inventory** (`references/traffic.md` step 3) plus a statement per host: *trusts the proxy CA (no pin)*, *pinned, bypass method X worked*, or *pinned, not bypassed*.
The bypass is a test enabler; the pinning control's *quality* (how it fails) is what you assess.

## Step 1 — ask the cheap question first: does the app trust a CA you add?

Most "pinning" is just an app that ignores the OS store. Add the pod proxy CA where *that runtime* looks, launch,
and see whether traffic flows through the proxy:

| Runtime / stack | Where it takes roots from | How to add the proxy CA (pod copy) |
|---|---|---|
| Windows apps via Schannel/CryptoAPI, .NET on Windows, Chromium/Electron on Windows, WebView2 | Windows certificate store | `certutil -addstore -user Root ca.cer` (current user) or `Import-Certificate -FilePath ca.cer -CertStoreLocation Cert:\CurrentUser\Root`; machine store needs admin |
| macOS apps via Security.framework, Chromium/Electron on macOS | keychain trust settings | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ca.pem` |
| Chromium/Electron on Linux | NSS user database | `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n podca -i ca.pem` (libnss3-tools) |
| OpenSSL consumers on Linux (curl, Python `ssl`, Go on Linux, .NET on Linux) | `/etc/ssl/certs` or env | `SSL_CERT_FILE=ca.pem` / `SSL_CERT_DIR=…` (per-process); Python `requests`: `REQUESTS_CA_BUNDLE`; curl: `CURL_CA_BUNDLE` |
| Node.js (main-process `https`/`tls`) | bundled list + extra | `NODE_EXTRA_CA_CERTS=ca.pem` — affects Node's own TLS only; Chromium's network stack ignores it |
| Java | `$JAVA_HOME/lib/security/cacerts` (default password `changeit`) | `keytool -importcert -alias podca -file ca.der -keystore "$JAVA_HOME/lib/security/cacerts" -storepass changeit`, or per-process `-Djavax.net.ssl.trustStore=/path/ts.jks -Djavax.net.ssl.trustStorePassword=…` |

Which result you got:

- Traffic appears in the proxy → no effective pin on that host. Record it, inventory the endpoints, done with this step.
- The app fails or shows a certificate error → a pin or a private trust store; continue. `-Djavax.net.debug=ssl:handshake`
  (Java) and the app's own log show *which* check rejected the chain; `tshark -Y tls.alert_message` shows the alert the client sent.
- The app does not connect to the proxy at all → it ignores proxy settings: redirect at the network layer on the pod
  (`iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 8080` with the proxy in transparent mode;
  or `mitmdump --mode local:<process>` — capture-by-process needs a mitmproxy release that supports `local` mode, so run
  `mitmdump --help | grep local` first), and note proxy-blindness as a lead (`references/traffic.md`).

## Step 2 — read what is pinned, from the code, before bypassing it

Search the install tree and decompiled/extracted code for the pin material and the verify hook:

```bash
rg -n -i 'sha256/|sha256-|spki|pin[-_ ]?set|setCertificateVerifyProc|certificate-error|ignoreCertificateErrors' extracted/
rg -n 'CertificatePinner|X509TrustManager|HostnameVerifier|SSLContext\.init|checkServerTrusted' jadx-out/        # Java
rg -n 'ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback|RemoteCertificateValidationCallback|X509Chain' ilspy-out/
strings -n 8 app | rg -i 'sha256/|BEGIN CERTIFICATE|\.pem|\.cer|\.crt'       # native: embedded pins, bundled roots
go version -m ./app 2>/dev/null | head -3                                      # Go binaries are static: stack = crypto/tls
```

Record: what is pinned (leaf, SPKI hash, a private CA bundled with the app), which hosts, and whether a
fallback path exists (a "debug"/`--insecure` flag, a config key to disable verification, a pin-update endpoint).
A pin set that includes a CA *you* can obtain a certificate from (a public CA) is weaker than the leaf pin and still a finding.

## Step 3 — per-runtime bypass (pod copy), cheapest first

**Observe without breaking TLS.** If the app honours `SSLKEYLOGFILE` (Chromium/Electron, Firefox, curl and OpenSSL-based
clients with keylog support; Node with `--tls-keylog=file`), pinning is irrelevant: the session keys are written to
a file and the capture decrypts offline.
`SSLKEYLOGFILE=/workspace/tmp/keys.log ./app &` then
`tshark -r cap.pcapng -o tls.keylog_file:/workspace/tmp/keys.log -Y http2` (`ssl.keylog_file` on pre-3.0 Wireshark). The keys
file is evidence (`rules/core.md` §8). Java does not write one this way.

**Electron / Chromium-based.**
1. Read the main process for `session.setCertificateVerifyProc(...)` and `app.on('certificate-error', ...)` — a
   verify proc that compares the chain to pinned hashes is the whole control, and also the thing to patch.
2. Read the **fuses** before editing the asar: `npx @electron/fuses read --app <path-to-app>` (operator-provisioned
   Node). `EnableEmbeddedAsarIntegrityValidation` (macOS/Windows) makes a modified `app.asar` refuse to start; `RunAsNode`/
   `EnableNodeCliInspectArguments` off removes the easy launch-flag routes. Record the fuse state: it is an assessment fact.
3. If editable: `asar extract resources/app.asar x/`, patch the verify proc to accept your CA, `asar pack x/ resources/app.asar`
   (`references/electron.md`). Otherwise launch the pod copy with `--proxy-server=http://127.0.0.1:8080` and, for a test
   run, `--ignore-certificate-errors` (weakens fidelity: it also disables the app's own pin logic, so say so).

**Java (desktop).** A custom `X509TrustManager`/`HostnameVerifier` or OkHttp `CertificatePinner` in a JAR: decompile
(`references/decompile.md`), patch the `checkServerTrusted` body to return, rebuild the JAR (this breaks a JAR
signature; note it) — or put your CA into the `cacerts` the app's bundled JRE reads (a bundled runtime has its own
`lib/security/cacerts`, not the system one).

**.NET.** Windows store first (Step 1). A pin in code is `ServicePointManager.ServerCertificateValidationCallback`
(Framework) or `HttpClientHandler.ServerCertificateCustomValidationCallback` / `SslClientAuthenticationOptions.RemoteCertificateValidationCallback`
(.NET Core and later): decompile (`references/decompile.md`), patch the callback to return `true` in an IL editor (dnSpy-class on Windows),
and run the patched copy on the pod/VM.

**Native TLS (OpenSSL/BoringSSL/Schannel/SecureTransport) — Frida.** Frida 17 module-object form (`skill_ref('mobile-methodology', 'android-dynamic-setup-frida')` Step 3):

```js
// OpenSSL-style client with an exported libssl: stop the library from rejecting the chain.
const libssl = Process.getModuleByName('libssl.so.3');                         // libssl.so.1.1 / libssl-3-x64.dll as the app loads it
Interceptor.attach(libssl.getExportByName('SSL_CTX_set_verify'), {
  onEnter(args) { args[1] = ptr(0); }                                          // SSL_VERIFY_NONE
});
Interceptor.attach(libssl.getExportByName('SSL_get_verify_result'), {
  onLeave(retval) { retval.replace(ptr(0)); }                                  // X509_V_OK
});
```

```js
// Windows CryptoAPI chain policy: report success (dwError sits at offset 4 of CERT_CHAIN_POLICY_STATUS).
const crypt32 = Process.getModuleByName('crypt32.dll');
Interceptor.attach(crypt32.getExportByName('CertVerifyCertificateChainPolicy'), {
  onEnter(args) { this.status = args[3]; },
  onLeave(retval) { this.status.add(4).writeU32(0); retval.replace(ptr(1)); }
});
// macOS: hook Security.framework's SecTrustEvaluateWithError and make it return true (retval.replace(ptr(1))).
```

Run with `frida -f ./app -l bypass.js` (spawn) or `frida -p <pid> -l bypass.js` to attach. Static OpenSSL/BoringSSL (no exported symbols —
Go, Rust, Flutter/Dart, Chromium-derived apps) needs the verify function located by signature or offset: that is reversing,
`skill_ref('binary-methodology', 'static-analysis')`. Flutter/Dart desktop and Go apps ignore the system proxy and often system roots;
rely on network-layer redirection plus an offset patch, and say so.

## Step 4 — assess and write it up

Per endpoint host, one line: **(a) no pin — proxy CA accepted**; **(b) pinned — bypassed by <method>, control failed because
<hookable single check / fallback flag / bundled CA writable / no pin on the update channel>**; **(c) pinned — not bypassed
within the identified stacks**: record the pin set and TLS failure as the evidence the control exists and continue with static
analysis (`references/decompile.md`) and non-TLS channels. A missing pin on an *update* or *authentication* host is a
finding of its own (`references/privesc-config.md`, update channels); a missing pin on a telemetry host usually is not.

## Negative controls and false positives

- "Certificate error" can be a clock skew, a missing intermediate, SNI/ALPN mismatch, mutual-TLS (client certificate)
  requirement, or an HTTP/3-only host (`references/traffic.md`) rather than a pin: rule out with `openssl s_client -connect host:443 -servername host`
  and the handshake log before calling it pinning.
- A bypass that works only with `--ignore-certificate-errors` shows the app has no *other* verification being tested.
- Pinning that a local administrator can defeat is not itself a finding; the finding is sensitive traffic whose only protection is a pin that fails to the
  documented bypass without needing admin, or a trust-store/pin override writable by a non-admin (`references/privesc-config.md`).

## Next steps

- Captured endpoints and auth-header/token shapes → `references/traffic.md` step 3, then `skill_ref('web-api', 'recon')`.
- Pin logic in native code with no exported symbols, or custom crypto in the handshake → `skill_ref('binary-methodology', 'static-analysis')`.
- App is a mobile twin of the desktop client → `skill_ref('mobile-methodology', 'frida-dynamic')`.
- Bundled private key/CA found while locating pins → `references/secrets-memory.md`.
