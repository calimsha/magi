# gRPC-Web Testing

gRPC-Web is browser gRPC over HTTP/1.1 or HTTP/2 POSTs, translated to native gRPC by a proxy (Envoy's gRPC-Web filter) or in-process module. `grpcurl` cannot speak it; use `curl` plus a frame decoder. Authorization logic is the native-gRPC one: **run it from `skill_ref('web-api', 'grpc')`** (per-method BFLA, BOLA, proto3 field presence, per-message stream auth) and use this file only for the transport. Confirm scope before running anything active.

## 1. Recognize it

| Item | Value |
|---|---|
| Request `Content-Type` | `application/grpc-web` (= `+proto`), `application/grpc-web+proto`, `+json` |
| Text mode | `application/grpc-web-text` (base64 body; client signals via `Accept: application/grpc-web-text`) |
| Path | `POST /<package>.<Service>/<Method>` |
| Frame | 1 flag byte + 4-byte big-endian length + message; flag MSB set (`0x80`) = **trailers frame** carrying `grpc-status:`/`grpc-message:` as `key: value\r\n` lines in the body |
| Client UA header | `X-User-Agent: grpc-web-javascript/…`; the JS client also sends `X-Grpc-Web: 1` |

Check the bundle (`*_grpc_web_pb.js`, `*_pb.js`) for `/<pkg>.<Service>/<Method>` strings and message-class field numbers: that is the schema when reflection is off. Only unary and server-streaming are supported; expect no client/bidi streams.

## 2. Frame helpers (bash + stdlib python)

Encode a request message from the `.proto`/bundle schema, with the `protoc` of the `grpc-python` manifest entry (absent: `tool_request(tool="grpc-python", reason="…")`):

```bash
test -x /opt/my-resources/venvs/grpc/bin/python
# one-time: msg.bin from a text-format message and the proto you recovered
printf 'document_id: "1"' | /opt/my-resources/venvs/grpc/bin/python -m grpc_tools.protoc --encode=doc.GetDocumentRequest -I ./protos doc.proto > msg.bin
python3 - <<'PY' > body.bin
import struct,sys
m=open('msg.bin','rb').read()
sys.stdout.buffer.write(b'\x00'+struct.pack('>I',len(m))+m)
PY
# text mode: base64 the framed body
base64 -w0 body.bin > body.b64
```
Empty-message frame = five zero bytes (`AAAAAAA=` in base64).

Send and decode:

```bash
curl -s -i -m 20 -X POST 'https://<TARGET>/doc.DocumentService/GetDocument' \
  -H 'content-type: application/grpc-web+proto' -H 'x-grpc-web: 1' \
  -H "authorization: Bearer $TOKEN_LOW" --data-binary @body.bin -o resp.bin -D resp.hdr

# text mode
curl -s -m 20 -X POST 'https://<TARGET>/doc.DocumentService/GetDocument' \
  -H 'content-type: application/grpc-web-text' -H 'accept: application/grpc-web-text' \
  --data-binary @body.b64 | base64 -d > resp.bin

python3 - <<'PY'
import struct
d=open('resp.bin','rb').read();i=0
while i+5<=len(d):
    f=d[i];n=struct.unpack('>I',d[i+1:i+5])[0];p=d[i+5:i+5+n];i+=5+n
    print('TRAILERS' if f&0x80 else 'DATA',p if f&0x80 else p.hex())
PY
/opt/my-resources/venvs/grpc/bin/python -m grpc_tools.protoc --decode_raw < <(python3 -c "import struct;d=open('resp.bin','rb').read();n=struct.unpack('>I',d[1:5])[0];import sys;sys.stdout.buffer.write(d[5:5+n])")
```
Base64 padding may occur mid-stream in text mode; if `base64 -d` errors on a streaming
response, decode each padded chunk separately instead of the whole body. A bare HTTP 200 does
**not** mean success: read `grpc-status` in the trailers frame or response headers
(trailers-only responses carry it in headers). `0` OK, `7` PERMISSION_DENIED, `16`
UNAUTHENTICATED, `12` UNIMPLEMENTED. A 200 with `grpc-status: 16` is still a denial.

## 3. Test order

1. **Method inventory** from the bundle (and §4). For every method: no credentials, low-privilege,
   cross-object (BOLA) — exactly the tests in `skill_ref('web-api', 'grpc')`; only the
   curl+frame step differs. Record `grpc-status` per method, not HTTP status.
2. **Bypass the translation layer.** Send the same call as native gRPC to the same host/port
   (`grpcurl`, per the grpc reference) and to any other listener the proxy fronts. Envoy-style
   deployments often apply authn only on the grpc-web route; compare the results of
   `application/grpc`, `application/grpc-web`, and a JSON transcoding route if one exists.
3. **Content-type matrix** on a protected method: `grpc-web`, `grpc-web-text`, `grpc-web+json`,
   `application/grpc`. A filter keyed on one content type may skip the others.
4. **Negative control:** the same frame with a malformed length prefix (flip one length byte) must
   be rejected by the proxy (grpc-status `13`/`3` or HTTP 4xx) — a clean OK means the proxy
   is not parsing the body and your previous 200s need re-checking for caching/stubbing.

## 4. Reflection through the proxy

Reflection (`grpc.reflection.v1.ServerReflection/ServerReflectionInfo`, and `v1alpha`) is a
**bidirectional** stream, which grpc-web does not carry (verify), so a browser-path call usually fails even when the backend has it enabled. Test
both paths and report which door is open:

```bash
grpcurl -max-time 20 <TARGET>:443 list          # native, TLS (add -plaintext for h2c)
curl -s -m 20 -X POST 'https://<TARGET>/grpc.reflection.v1.ServerReflection/ServerReflectionInfo' \
  -H 'content-type: application/grpc-web+proto' --data-binary @body.bin -i
```
A successful native `list` through the edge is a finding (same as the grpc reference);
a grpc-web failure alone is not a negative result for reflection.

## 5. Proxy-specific trust issues

- **Identity in headers.** Edge proxies often inject `x-user-id`, `x-tenant-id`, `x-forwarded-*`
  or `x-envoy-*` after validating a JWT/ext-authz. Send those yourself, with and without a
  credential, on grpc-web **and** native routes; if the backend trusts them, any caller
  becomes any user. This is the same test as "Identity supplied in metadata" in the grpc
  reference, run through the gateway. Negative control: same request with no injected header,
  same account — the response must differ (otherwise the header is not trusted and there is
  no finding).
- **Header → metadata mapping.** Browsers cannot send HTTP trailers; grpc-web clients encode
  request metadata as HTTP headers and the proxy lifts them into gRPC metadata. Probe
  case variants and duplicate headers; HTTP/1.1 header names may arrive upper/mixed-case.
- **Query-param metadata.** A client may advertise request data/metadata as URL query params, and the proxy should strip them.
  Check whether `?authorization=…`/`?x-user-id=…` are honored or leak to logs.
- **CORS.** Expect `Access-Control-Allow-Credentials` + `Allow-Headers` echoing the preflight + `Expose-Headers: grpc-status,grpc-message`. A reflected arbitrary `Origin` with credentials enabled lets any site drive authenticated grpc-web calls with the victim's cookies: send preflight/requests with `Origin: https://canary.invalid`; the header response is the evidence. Cookie-authenticated calls with a custom content type are CSRF-resistant only if preflight is enforced: probe with `Content-Type: application/x-www-form-urlencoded` or `text/plain` carrying a valid frame.
- **Unary-only compression and size limits:** `Content-Encoding` handled by the proxy; oversized
  bodies are a loud test — confirm scope first.

## 6. Evidence and completion

Evidence: curl command, decoded DATA/TRAILERS output with `grpc-status`, the principals used,
and the native-route comparison. Complete when each method in the bundle inventory has a recorded
`grpc-status` for none/low-priv/cross-object on the grpc-web route and the native route, and the
content-type matrix, header-injection and CORS checks each have a stated result.

Cleanup: delete `msg.bin`, `body.*`, `resp.*` containing real data; revert any object your
state-changing probe touched (owned fixtures only).

## Next steps

Authorization logic and field-presence checks: `skill_ref('web-api', 'grpc')`. Header-trust and CORS
framing: `web-authz` and `web-client-side`. Reading the generated JS/protos for hidden methods:
`references/recon.md`.
