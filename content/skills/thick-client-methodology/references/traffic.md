# Traffic Interception — Proxy Awareness, Pinning, Non-HTTP

Scope/ROE: interception runs on the pod (proxy/capture on your own interfaces). Running a
capture *on the target host* or installing a CA there is `state-change`; MITM of live
target-side traffic additionally affects real users — say so in the hand-back before
doing it on any shared host.

## Step 1 — classify what the app speaks

`strace`/Process Monitor-class traces or one `tcpdump`/`tshark` pass classify this in minutes, before any proxy fight:

- **Standard HTTP(S) via a system proxy setting** → the easy case: point the pod's proxy
  (Burp/ZAP/`mitmproxy`, installed per the assignment's tool list) at the app. Many
  clients honour `HTTP_PROXY`/`HTTPS_PROXY` env vars even without an in-app setting —
  set them when launching the app on the pod.
- **HTTP(S) but ignores proxies** → transparent redirection (pod `iptables`/`redsocks`-
  class if installed) or patch the client (Electron: command-line switches; native:
  config keys). Record which the app supports; proxy-blindness is itself a finding lead
  (security tooling can't audit it either).
- **Certificate pinning** → see below.
- **HTTP/3 over QUIC (UDP)** → HTTP/3 (RFC 9114) runs on QUIC over UDP, usually 443 but
  any UDP port an `Alt-Svc: h3=":port"` advertises. A `tcpdump`/`tshark` pass that shows
  UDP flows (`tshark -Y quic`) beside, or instead of, TCP/443 is the tell. An HTTP proxy
  log is not an endpoint inventory: QUIC flows bypass a TCP-only proxy entirely, so an
  empty or short proxy log proves nothing about what the client contacts, and TLS
  decryption of QUIC is proxy/tool and version dependent (check the tool's own support).
  Many clients retry over TCP/HTTP2 when QUIC is blocked (client-dependent): blocking
  UDP on the pod to force that fallback is a legitimate test step, but record that
  it changes the traffic you observe. If neither interception nor fallback works, record the
  limitation (endpoints seen via capture metadata only: IPs, SNI where visible, timing)
  rather than concluding there are no further endpoints or no API.
- **Non-HTTP protocols** (MQTT, raw TCP, AMQP, SSH-based channels, custom) → the
  proxy is the wrong tool; capture and decode (`tshark` dissectors cover MQTT/AMQP;
  a custom binary protocol is a `binary-methodology` reversal job).
- **gRPC** → classify by transport: standard gRPC is carried over HTTP/2 (gRPC's
  PROTOCOL-HTTP2 spec), so an HTTP/2-capable proxy sees it when the client honours the
  proxy and trusts its CA; framing is protobuf, so decoding needs the `.proto`/reflection.
  Pinning and proxy-blindness above apply as for any HTTP client. `web-api`'s gRPC
  reference applies (`skill_ref('web-api', 'grpc')`).

## Step 2 — certificate pinning

Signals: app works fine but the proxy shows only TLS attempts (or CONNECT with no
payload), errors like "certificate verify failed" in logs, hardcoded CA/SPKI pins in the
install tree (`.cer`/`.der` files, pinned hashes in strings/JS).

Approaches, cheapest first — **on the pod copy only** (on a target host these are `state-change`):

1. **Electron/Chromium**: launch with proxy/CA options (see `electron.md`); a
   `--ignore-certificate-errors`-class switch exists but weakens the test's fidelity —
   prefer extracting pins from the JS to document the control, then assess whether the
   pin set is bypassable (pin to a CA the proxy's CA chain could subvert is still a
   finding-class weakness).
2. **Frida hooking** (if installed — check `command -v frida`) of the verify callback, and the
   per-runtime recipes (trust-store route first, Electron fuses, Java/.NET patching, native
   OpenSSL/Schannel/SecureTransport, `SSLKEYLOGFILE`): `references/desktop-pinning.md`. The
   mobile twin of the app: `skill_ref('mobile-methodology', 'frida-dynamic')`.
3. **Decompile and patch the check** (Java/.NET: rewrite the verify method and rebuild/
   hot-patch; native: `binary-methodology` patching) — highest effort, last resort.
4. **If pinning cannot be bypassed**: the capture isn't wasted — record the pin set and
   the TLS failure as *evidence the control exists*, and pivot to static analysis
   (`decompile.md`) plus the non-TLS channels.

## Step 3 — build the endpoint inventory

Regardless of transport, the deliverable is the same: a `/workspace/recon/` file listing
every endpoint, method/message, auth header/token format, and parameter observed — this
is what `web-api`/`web-methodology` testing then works from. Diff it against the static
inventory (`recon-local.md`).

## Gate pointers

- Proxy on the pod: no gate.
- Installing a proxy CA or capture driver on the target host: `state-change`
  (`rules/core.md` §2).
- Intercepting traffic of real target users beyond the app under test: name it in the
  hand-back; it needs operator sign-off before you start.
