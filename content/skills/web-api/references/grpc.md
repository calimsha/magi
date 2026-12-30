# gRPC and Protobuf API Testing

gRPC is HTTP/2 plus a binary protobuf body; ordinary web proxies and scanners see nothing. Confirm scope before running anything active.

**Tooling — operator-provisioned:** `grpcurl` is not bundled in the Exegol FULL image.
Check `command -v grpcurl`; if missing, hand back the exact prerequisite: a working
`grpcurl` executable on the pod's PATH (for example `/opt/my-resources/bin/grpcurl`).
Workers do not install it or build a replacement protocol client (`rules/core.md` §5).
Bound every unary call —
`grpcurl` defaults to `-max-time 0` (wait forever). A streaming method that holds the
connection open is a long-running command: run it as a job (`job_start`) per `rules/core.md` §4.

```bash
command -v grpcurl && grpcurl --version
grpcurl -plaintext -max-time 20 -connect-timeout 5 <TARGET>:50051 list
# TLS: drop -plaintext; add -insecure for a self-signed cert
```

Without reflection you need the `.proto` files — from the client bundle, a published SDK,
a source repo, or a mobile app's assets. **No `protoc` step is needed**, `grpcurl`
compiles them itself:

```bash
grpcurl -plaintext -import-path ./protos -proto doc.proto \
  -d '{"document_id":"1"}' <TARGET>:50051 doc.DocumentService/GetDocument
```

For a custom credential plugin, timing-controlled bidirectional stream or malformed
message that `grpcurl` cannot express, use an existing provisioned client capable of
that probe. If none fits, hand back the required capability, target `.proto` files and
candidate tools checked; do not hand-roll a protocol client as a missing-tool fallback.

## Enumeration via server reflection (WSTG-APIT-01)

Reflection hands any client the full schema.

```bash
grpcurl -plaintext <TARGET>:50051 list                      # services
grpcurl -plaintext <TARGET>:50051 list doc.DocumentService  # methods
grpcurl -plaintext <TARGET>:50051 describe doc.GetDocumentRequest
```
A successful `list` is itself a finding on an internet-facing service. Also probe the standard side-services, commonly registered without auth:
```
grpc.health.v1.Health/Check      grpc.channelz.v1.Channelz/*      envoy.admin.v3.*
```

## Method-level authorization — BFLA (WSTG-APIT-04)

Interceptors register per-server or per-service, never per-method, so coverage gaps are
the norm. Call every method with no credentials, then with a low-privilege one:

```bash
grpcurl -plaintext -d '{"document_id":"1"}' <TARGET>:50051 doc.DocumentService/GetDocument
grpcurl -plaintext -H "authorization: Bearer $TOKEN_LOW" -d '{}' \
  <TARGET>:50051 admin.AdminService/ListAllTenants
```
Secure results are `UNAUTHENTICATED` (16) with no credential and `PERMISSION_DENIED` (7)
for a valid but insufficient one. Chase `OK`, `NOT_FOUND` and `UNIMPLEMENTED` —
`UNIMPLEMENTED` on one method while its neighbours authenticate usually means that method
is served by a differently-registered service. Check auth-skip allowlists too: a server
exempting `/Health/Check` by prefix may exempt `/Health/CheckAdminThing`.

## Identity supplied in metadata

Metadata is client-controlled. Where an edge proxy is trusted to inject identity and the
service never re-verifies it, injecting it yourself is a complete auth bypass:

```bash
grpcurl -plaintext -H "x-user-id: 1" -H "x-tenant-id: 1" -H "x-forwarded-user: admin" \
  -d '{"document_id":"1"}' <TARGET>:50051 doc.DocumentService/GetDocument
```
Try both directly against the service port and through the gateway, which may strip some
headers and not others.

## Object-level authorization — BOLA (WSTG-APIT-02)

Identical logic to REST BOLA in `references/authorization.md`: two real accounts,
distinguishable objects, swap only the id and keep your own credential.

```bash
grpcurl -plaintext -H "authorization: Bearer $TOKEN_A" \
  -d '{"document_id":"<B_OWNED_ID>"}' <TARGET>:50051 doc.DocumentService/GetDocument
```
Cover every method naming an object, not just the read path: `Update`/`Delete`/`Export`
variants too.

## Field presence: the guard that does not run

In proto3 a non-`optional` scalar has no presence information — an omitted
`string tenant_id` reaches the handler as `""`, an `int64 limit` as `0`. So
`if req.TenantId != ""` does not run when the field is absent, and whatever the zero
value selects is what you get.

Omitting the field and sending `""` produce the **identical** wire message (proto3 does not serialize a default), so observe whether the zero-value branch is more permissive than a populated one:

```bash
grpcurl -plaintext -d '{"document_id":"1"}' <TARGET>:50051 doc.DocumentService/GetDocument
grpcurl -plaintext -d '{"document_id":"1","tenant_id":"<REAL_TENANT>"}' \
  <TARGET>:50051 doc.DocumentService/GetDocument
```
If the omitted case returns *more* (unscoped rows, a cross-tenant object, an unbounded page), the guard did not run; that is a complete finding. Same for `limit`/`page_size` (`0` read as "no limit") and enums (the first-declared member is the silent default, often the permissive one).

Whether the field was declared `optional` (restoring presence, making the guard real)
needs the `.proto` → `code-audit-methodology` (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`).

## Streaming: authorization per message

Auth at stream open covers the first message only. Open the stream legitimately, then
change the object id between messages — `grpcurl -d @` reads JSON documents from stdin:

```bash
printf '{"document_id":"<OWN_ID>","patch":"a"}\n{"document_id":"<B_OWNED_ID>","patch":"b"}\n' \
  | grpcurl -plaintext -max-time 20 -H "authorization: Bearer $TOKEN_A" -d @ \
    <TARGET>:50051 doc.DocumentService/UpdateDocuments
```
Each message must be independently authorized. On a long-lived stream, also revoke the
session or demote the role mid-stream and confirm subsequent messages start failing.

## Unknown fields, limits and error mapping

**Unknown fields must reach the tested surface.** `grpcurl` rejects unknown JSON
fields locally by default; `-allow-unknown-fields` discards them during parsing, so
neither mode delivers an undeclared `is_admin` field to the service.

For a JSON transcoding gateway, use `curl` to submit the documented JSON request with
and without the extra field (for example `{"document_id":"1","is_admin":true}`),
then compare server-side effects, not just status codes. For native protobuf, use an
operator-provisioned descriptor-aware binary probe that preserves the extra field's
actual number, wire type and value through serialization. Obtain those details from
the downstream schema and retain the emitted message as evidence; a JSON field name
alone cannot identify a protobuf wire field. If that tooling or schema is missing,
hand back the exact prerequisite instead of inventing an encoder.

Oversized messages and deeply-nested recursive types should give a bounded
`RESOURCE_EXHAUSTED` rather than a worker death; that test is loud, so confirm scope
first. A handler letting an exception escape returns `UNKNOWN` (2) with the exception text
in the status message — check output for stack traces, connection strings and hostnames.

## Transcoding gateways

grpc-gateway, Envoy's JSON transcoder and ASP.NET's gRPC-JSON bridge expose the same
methods over ordinary HTTP/1.1 JSON, frequently on a different port with a different or
absent interceptor chain. Run the method-level authorization tests against both doors:

```bash
curl -s -i https://<TARGET>/v1/documents/1 -H "authorization: Bearer $TOKEN_LOW"
```
Look for the gateway's descriptor endpoints (`/openapi.json`, `*.swagger.json`) — they are
the transcoded route inventory.

## Next steps

BOLA/BFLA severity and the two-account setup: `references/authorization.md`; privilege escalation: `web-authz`. Credentials leaked in metadata or error output chain into `web-session`. Injection through an RPC field: `web-injection-sqli`, `web-injection-other`, `web-injection-deserialization`. Source-level review: `code-audit-methodology` (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`).
