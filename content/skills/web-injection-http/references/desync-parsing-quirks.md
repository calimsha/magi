# Desync Parsing Quirks — TE.0, Chunk Terminators/Extensions, Trailers, HTTP/2 CONNECT, HTTP/3

Extends `request-smuggling.md` (classic and CL.0/0.CL/Expect) and `http2-smuggling.md` (downgrade). Read the safety section first: **every desync proof below is lab-only, or a single gated, bounded probe against an in-scope target.** Never run floods, repeated Intruder poisoning loops, or CONTINUATION/reset-style DoS against a real target.

## 0. Safety and proof design

- **Even a "complete" smuggled request is risky** (the extra response may be handed to the next client). On a live target: (a) detect with the timing/parser-discrepancy probe in `request-smuggling.md` (no attacker prefix is left on the connection), (b) if a differential is found, get an approved `state-change` gate whose `next_step` names the exact request, then send **one** request, a unique harmless marker path, then stop; no loops, no capture of other users' requests, no redirect-to-attacker prefixes.
- **Preferred proof is a lab replica**: reproduce the proxy+backend pair locally (the vendor image/version found by fingerprinting, or [`http-garden`](https://github.com/narfindustries/http-garden) which differentially tests HTTP servers/proxies and generates the discrepancy) and report the real target's differential evidence plus the lab desync. A lab desync with a fingerprinted-identical stack is a valid finding when live exploitation is out of scope.
- **Mandatory tooling hygiene**: disable the proxy's automatic `Content-Length` fix-up and chunk normalization (Burp: untick "Update Content-Length", use a raw socket or Turbo Intruder/HTTP Request Smuggler with request-engine `HTTP1`), keep chunk sizes **hex**, end a chunked body with `0\r\n\r\n` (and a final empty line when the backend treats the body as the next request), and use a fresh connection per attempt. Record the exact bytes (`\r\n` explicit).

## 1. TE.0 (frontend honours `Transfer-Encoding`, backend ignores it → implicit zero)

The `CL.0` idea with `Transfer-Encoding`.

1. **Preconditions**: a frontend that dechunks, a backend endpoint that ignores a body (static route, `OPTIONS`, redirect, error route), reuse of the upstream connection. HTTP/2 at the edge does not prevent it if the hop to the origin is HTTP/1.1.
2. **Probe shape** (lab or gated): a chunked request whose chunk contains a complete second request; if the backend ignores TE it reads the chunk bytes as a new request:
```http
OPTIONS / HTTP/1.1
Host: lab.example
Transfer-Encoding: chunked
Connection: keep-alive

35
GET /te0-marker HTTP/1.1
Host: lab.example
X: X


0

```
   (`35` = 53 bytes: the embedded request's three lines plus its terminating blank line, as chunk data; the chunk's own CRLF is the second empty line, then `0` and a final empty line. Recount the length whenever you change a byte, hex only.) A second response on the same connection for `/te0-marker`, or a 404 for the marker path in the origin log, shows the backend parsed the chunk as a request. If the backend ignores TE and the embedded request is *incomplete* (left unterminated to capture the next request), the prefix stays pending on the connection — that variant affects other users and is never used here.
3. **Method matters**: `OPTIONS` can work where `GET`/`POST` fail; try `OPTIONS`, `GET`, `HEAD`, `POST` against routes that do and do not read bodies.
4. **Negative control**: send the same bytes without `Transfer-Encoding` (so the frontend does not dechunk): no second response. And send to an endpoint that does read bodies: no desync.
5. **Remediation direction**: HTTP/2 or HTTP/3 end to end to the origin; reject requests with both ambiguous framing and a bodiless method; patch the edge.

## 2. Chunk line terminators, extensions and oversized chunks ("funky chunks")

RFC 9112 §7.1 (chunked coding) allows only CRLF after chunk lines (lone LF is allowed only in the start line/headers), and chunk extensions are `;name=value` tokens. Parsers are lax about bytes in a discarded extension, so the pair of hops disagrees on where a chunk header ends:

| Variant | Frontend sees | Backend sees | Probe element |
|---|---|---|---|
| TERM.EXT | `\n` in an extension = line end | `\n` is part of the extension | `2;\nxx\r\n45\r\n0\r\n\r\nGET /two…` |
| EXT.TERM | `\n` inside an extension (ignored) | `\n` = line end | `45;\nAAAA…[69 bytes]\r\n0\r\n\r\n…` |
| TERM.SPILL | an arbitrary 2 bytes (e.g. `XX`) after a chunk body = terminator | excess bytes after chunk ("spill") ignored | `5\r\nAAAAAXX45\r\n0…` |
| SPILL.TERM | spill ignored | `\rX` = terminator | `5\r\nAAAAA\rX2\r\n45\r\n0…` |

`45` (69 bytes) holds exactly `0\r\n\r\nGET /two HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n`, and `\r\n0\r\n\r\n` follows it: recount for your host and path (in EXT.TERM the run of `A` has the same length).

Both hops can still agree on `Transfer-Encoding: chunked`; this class **needs no CL/TE conflict**, so header-conflict filters and "reject both CL and TE" do not stop it, and many proxies forward extensions intact.

**Black-box detection without poisoning**: send single-hop malformed chunk lines **directly at each hop you can reach** (lab, or the origin if in scope) and compare accept/reject: `1;\nA\r\n0\r\n\r\n`, `1;x=\nA\r\n0\r\n\r\n`, `1\r\nAX\r\n0\r\n\r\n` (oversize chunk), `1\nA\r\n0\r\n\r\n` (bare LF everywhere). Two hops with different verdicts are a candidate pair; then reproduce the full desync in the lab. Known fixed examples: Netty chunk-extension parsing (GHSA-fghv-69vj-qj49, affected ≤4.1.124.Final / ≤4.2.4.Final). Match the stack's version to vendor advisories before claiming exposure.

## 3. TE.TE obfuscation catalogue (per hop pair — try each as its own probe)

Goal: one hop recognises chunked, the other does not. Variants: `Transfer-Encoding : chunked` (space before colon), `Transfer-Encoding: xchunked`, `Transfer-Encoding: chunked` with a leading tab/VT/FF (`\t`, `\x0b`, `\x0c`), `Transfer-Encoding:\n chunked` (obs-fold continuation), a duplicate header with `identity`/garbage first, `Transfer-Encoding: chunked, identity` / `identity, chunked`, `chunked;q=1`, `"chunked"`, mixed case `ChUnKeD`, bare-LF header termination, `Transfer-Encoding` hidden after a header with an embedded NUL/CR. HTTP/2 adds header-name case and pseudo-header forms → `http2-smuggling.md`.

## 4. Trailer parsing discrepancies

A chunked body can end with trailer fields: `0\r\nName: value\r\n\r\n`. RFC 9110 §6.5.1 forbids framing, routing and auth fields (`Content-Length`, `Transfer-Encoding`, `Host`, `Authorization`, …) in trailers, but implementations differ:

- **Trailer merged into headers by the backend** while the frontend neither forwards nor filters trailers: put a header the frontend strips or controls (`X-Forwarded-For`, `X-Internal-User`, `X-Original-URL`, `Content-Length`, `Transfer-Encoding`) into the trailer. Probe harmlessly with `0\r\nX-Trailer-Probe: <marker>\r\n\r\n` and an app/echo endpoint that reflects request headers or a log; a reflected marker proves the app reads trailers as headers. Then test whether a header the proxy normally overwrites survives in a trailer (affects only your own request; no gate beyond ordinary noise rules).
- **Trailer `Content-Length`/`Transfer-Encoding` honoured late** — a parser that applies a trailer-supplied framing header to the *next* message is a smuggling primitive; test only on a lab replica.
- **Trailers without TE / `TE: trailers`** and HTTP/2 trailer frames downgraded to HTTP/1.1 (frontend converts H2 trailers to chunk trailers; check that framing headers cannot ride through).

## 5. HTTP/2 CONNECT and HTTP/3

**HTTP/2 CONNECT**: a frontend that accepts `:method CONNECT` and forwards to `:authority` may open TCP connections to hosts and ports chosen by the client.
- Applicable when the edge/proxy speaks HTTP/2 and supports CONNECT (check the HTTP/2 `SETTINGS`; plain HTTP/2 servers may answer with `405`/`501` or a stream reset).
- **Safe test**: from a lab, one CONNECT stream to a harmless authority you own and a closed port (compare response/timing for open vs closed ports on **your own lab host**); on a real target, a single CONNECT to the proxy's own loopback health port counts as an in-scope SSRF-class probe and needs the same approval as any SSRF test → `skill_ref('web-injection-ssrf', 'detection-vectors')`. No port sweeps.
- Report as SSRF/internal reachability, with the request, the differential and the config (CONNECT allowed to which destinations).

### HTTP/3 downgrade and races

**Assumption:** HTTP/3 ends smuggling and adds nothing for races, and the tooling cannot reach it. QUIC framing has no CL.TE on the wire, but the edge rewrites to HTTP/1.1 or HTTP/2, QUIC has race primitives of its own, and some hosts answer only over HTTP/3.

**Signal:** `Alt-Svc: h3=":443"`; a state change that HTTP/1.1 and HTTP/2 races do not open; a name closed on TCP 443 (test UDP 443).

**Test** (Burp's HTTP/3 Adapter, `X-Http3: 1` or its always-where-possible setting; Turbo Intruder `engine=Engine.HTTP3`; detection also `curl --http3-only -I`, hand back the prerequisite if the build lacks it):
- Downgrade, your own request: `engine.queue(target.req, kettled=True)` with the header `foo: bar^~Transfer-Encoding:^schunked` (`^~` CRLF, `^s` space). Does the upstream see chunked? The `http2-smuggling.md` probes apply, `:scheme` and `:authority` included, as do `Content-Length` against DATA frames and invalid field names.
- Race, under the race gate: `concurrentConnections=1` and `gateMode='auto'`, forced with `'sda'` (single datagram) or `'qpack'` (blocked QPACK streams release requests together, where the server supports it) → `skill_ref('web-business-logic', 'timing-race')`.

**Proof:** the injected header visible in a response or log; two successes where one is allowed.

**Not it:** an action that also repeats sequentially; a desync seen only under Turbo Intruder's `AUTO` engine (for a desync use `BURP`: HTTP/1.1 with connection reuse off).

No QUIC floods or high-rate fuzzing.

## 6. HTTP/2 control-frame DoS family — version check only

Rapid Reset (CVE-2023-44487), CONTINUATION flood, MadeYouReset (VU#767506, CVE-2025-8671; the client provokes the *server's* `RST_STREAM` to dodge stream limits). These are **availability attacks**: on real targets identify the HTTP/2 stack and version and compare with the vendor advisory (a version check is evidence); a live exploit needs an explicit DoS-testing authorization and is still bounded. Lab reproduction uses a single local server with a frame-count cap and a watchdog.

## Completion

For each class tried: the hop pair or stack fingerprint, the exact bytes (with `\r\n`), the negative control, whether the proof was lab-only or a gated single live probe, and the remediation direction (HTTP/2 or HTTP/3 to the origin, strict chunk parsing, patched proxy version). Reject any result observed only once on a shared connection until reproduced in the lab.
