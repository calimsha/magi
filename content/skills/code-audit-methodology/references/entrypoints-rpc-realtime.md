# Code Audit Entry Points — RPC, GraphQL and Real-Time Surfaces

Scope/ROE and severity caveats: see `code-audit-methodology`.

The caller **is** present and usually authenticated; the failure is that **the route table
lives where the analyser never looked** (a `.proto`, a resolver map, a `socket.on` dispatch table) and **one
connection or request carries N operations**. Every question is a variant of *was **this** operation,
**this** field, **this** message authorized?*

## Scope

- gRPC and protobuf: the `.proto` as route inventory, interceptor coverage, streams, field presence, tooling
- GraphQL: the resolver graph as the real entry-point set
- WebSocket/SSE/SignalR/ActionCable: connection-time auth and what it fails to cover

A route grep finds nothing against gRPC, one route against GraphQL, and only the handshake against
Socket.io. Before believing a zero on these stacks, confirm the source set includes the generated service
base classes, resolver functions or message handlers: `references/framework-modeling.md`, Step 0.

## gRPC and protobuf

**The `.proto` is the route inventory** — every `rpc` an entry point, every request field
a source — and unlike a resolver map it is declarative, so the enumeration is exhaustive.

```bash
rg -n --no-heading '^\s*(service|rpc)\s+' /workspace/<name> --glob '*.proto'
rg -n --no-heading 'RegisterServer|ServerInterceptor|UnaryInterceptor|StreamInterceptor|BindService' \
  /workspace/<name> -g '!**/vendor/**'
```

**Interceptors are the middleware, and the question is coverage.** They register
per-server or per-service, never per-method, so read the registration site and enumerate
which methods fall under it. The recurring gap is a service registered on the same server
without the chain, or an auth-skip allowlist (`/Health/Check`) whose prefix match is
broader than intended.

**Metadata is client-supplied.** Find where the context principal is *constructed* and
check whether it derives from a verified credential or from a header an edge proxy was
trusted to strip. An interceptor that reads `md.Get("user-id")` and calls it a principal
is the whole finding.

**Streaming: authorize per message, not per stream.** Auth at stream-open covers message
one; every later message can name a different object.

```go
for {
    msg, err := stream.Recv()
    if err != nil { return err }
    docs.Update(msg.DocumentId, msg.Patch)   // principal checked at open, object never
}
```

Read every `Recv()` loop and `on('data')` handler for a re-check of the object id against
the principal. Then ask what happens when the principal's role or account status changes
mid-stream — almost always nothing, because nothing re-reads it.

**Proto3 field presence: the check that silently does not run.** Without `optional`, a
scalar that was never set is indistinguishable from one set to the zero value — an
omitted `string tenant_id` arrives as `""`, an `int64 limit` as `0`. So a presence guard
is not one:

```go
if req.TenantId != "" { scope = req.TenantId }   // omit the field: guard skipped entirely
```

The dangerous direction is whatever the zero value selects: a default-open branch, an
unscoped query, an unlimited page size. Grep the generated accessors for `Has*`/`hasField`
(emitted only for `optional` and message fields) and treat every scalar guard without one
as unenforced.

Settled in source, not on the wire: an omitted scalar and an explicit zero are the same bytes. Only the
`.proto` says whether the field is `optional`, and only the handler says which branch the zero selects.
There is no taint signature either.
→ `skill_ref('code-audit-languages', 'lang-go')` for the sibling nil/zero-value footguns

**Reflection and health services.** `reflection.Register(s)` publishes the full service
descriptor to any client that can connect. Record whether it is unconditional or behind a
dev flag, and whether that server is the internet-facing one.

**Transcoding gateways.** grpc-gateway, Envoy's JSON transcoder and ASP.NET's gRPC-JSON
bridge expose the same methods over plain HTTP, often on another port with a different or
absent interceptor chain — the cross-caller sweep at the transport layer.

### Tooling

Both are operator-provisioned (pinned, verified downloads); workers install neither.

- **`grpcurl`** (manifest id `grpcurl`, linked into `/opt/my-resources/bin`): check
  `command -v grpcurl`; if missing, hand back that exact prerequisite.
- **Python gRPC libraries** (manifest id `grpc-python`): a shared venv at `/opt/my-resources/venvs/grpc`
  holding `grpcio`, `grpcio-tools` and `grpcio-reflection`, pinned to one version. The image's default
  `python3` has none of them, so call the venv's interpreter by its absolute path, after checking it exists:

```bash
PY=/opt/my-resources/venvs/grpc/bin/python
test -x "$PY" && "$PY" -c 'import grpc, grpc_tools; print(grpc.__version__)'
# stubs from the target's .proto, written under /workspace/tmp (never into the audited tree)
mkdir -p /workspace/tmp/stubs && "$PY" -m grpc_tools.protoc -I /workspace/<name>/proto \
  --python_out=/workspace/tmp/stubs --grpc_python_out=/workspace/tmp/stubs /workspace/<name>/proto/service.proto
```

If the venv is missing, hand back the `grpc-python` id as the prerequisite and continue with `grpcurl` or
reading. The audited project's **own** dependencies go into the project venv, never this shared one.

#### Worker usage

`grpcurl` compiles `.proto` itself via `-import-path`/`-proto`; the venv is for stubs when you need a real
client. For verification, a throwaway service built from the target's `.proto` whose handler echoes which
branch the guard took makes the field-presence question a one-line observation and is the positive control
for probes against the real local instance. Probing a running service → `web-api` (`skill_ref('web-api', 'grpc')`).

## GraphQL

**Every resolver is an entry point.** The guard on `/graphql` runs once per request and
covers a query touching fifty resolvers. Enumerate the resolver map, not the route:

```bash
rg -n --no-heading '^\s*(type\s+(Query|Mutation|Subscription)|extend\s+type)' \
  /workspace/<name> --glob '*.{graphql,gql}'
rg -n --no-heading '@(Resolver|Query|Mutation|Subscription|ResolveField|FieldResolver)|resolvers\s*[:=]' \
  /workspace/<name> -g '!**/node_modules/**'
```

**Field resolvers are the under-reviewed half.** `Query.invoice` may check ownership;
the `Invoice.internalNotes` field resolver that runs afterwards usually checks nothing,
because it receives an already-loaded parent and assumes the parent's check covered it.
That breaks as soon as the type is reachable through a second parent —
`Customer.invoices`, `Search.results`, a mutation payload. Map each sensitive type to
*every* path that returns it and check the field resolvers against the weakest.

**Rate limits registered as HTTP middleware do not count operations.** Aliases and
batching put N operations in one request (`{ a: login(...) b: login(...) }`), so a limiter
keyed on requests permits N× what was intended. The source-side check is *where* the
limiter is registered — HTTP layer, or resolver/complexity layer — not whether one exists.

**Cache and DataLoader keys must carry tenant.** A loader keyed on `id` alone, shared
per-request or process-wide, returns tenant A's row to tenant B's resolver on a cache hit.
Read every key function and resolver memoization decorator for the tenant component;
black-box this is invisible on a cold cache, and it has no taint signature.
→ `references/authz-mechanism-mapping.md` to record it as an enforcement point

Introspection, depth/complexity DoS, field-suggestion leakage and alias denylist bypass
are the black-box side → `web-api` (`skill_ref('web-api', 'graphql')`).

## WebSocket, SSE, SignalR and ActionCable

**Auth is cached on the connection**, established once at handshake and standing for the
life of the socket. Two source-only consequences:

*Nothing re-reads the principal.* Grep for where the stored principal is refreshed after
the handshake; the usual answer is nowhere, so a revoked session or a demoted role does
not take effect until the client reconnects. Check the logout path in particular — it
usually clears a cookie and leaves every open socket authenticated.

*Per-action authorization is separate from connection authorization.* The handshake proved
who; each action still has to prove what.

```javascript
io.use(authenticateSocket);                       // proves identity, once
socket.on('subscribe-project', async projectId => {
  socket.join(`project:${projectId}`);            // any authenticated user, any project
});
```

**The room or topic name is the authorization object.** Treat every
`join`/`subscribe`/`Groups.AddToGroupAsync`/`stream_from` as an object access: what check
precedes it, and is the name tenant-namespaced (an un-namespaced `project:42` collides
across tenants as well as skipping a check)? Check the broadcast side symmetrically — a
correctly-scoped join is undone by a publish that fans out to the un-namespaced room.

```bash
rg -n --no-heading "socket\.on\(|\.join\(|AddToGroupAsync|stream_from|stream_for|subscribe\(" \
  /workspace/<name> -g '!**/node_modules/**'
```

CSWSH, `Origin` validation and the transport questions are the black-box side →
`web-client-side` (`skill_ref('web-client-side', 'messaging-storage')`).

## Recording it

Entry-point rows addressed the way an attacker addresses them (fully-qualified RPC method, resolver path,
socket action name), with the declared-auth column carrying what covers *that operation*, usually narrower
than what covers the connection:

```
record_map(components=[{"component": "<module/path>", "language": "go", "component_kind": "rpc",
           "entrypoints": ["/doc.DocumentService/UpdateDocuments|<module>/rpc/docs.go:112|stream-open only; per-message object never re-checked|msg.DocumentId reaches the update path"],
           "source": "<your scope_item>", "confidence": "high"}])
```

One row per sensitive field resolver, not one for `/graphql`; one per socket action name.

## Next steps

- The other half of the non-HTTP census, where there is no caller at all → `references/entrypoints-async-operational.md`
- Making the analyser see these as sources before trusting a zero → `references/framework-modeling.md`, Step 0
- Recording per-operation checks and what skips them → `references/authz-mechanism-mapping.md`
- Two front doors to one handler (transcoding gateway, second resolver path, legacy action) → the cross-caller sweep in `references/poc-bar-sweep-recording.md`
- Probing a running service → `web-api` (`skill_ref('web-api', 'grpc')`, `skill_ref('web-api', 'graphql')`); WebSocket transport → `web-client-side`
- Exploiting a confirmed class → `web-authz` for BOLA/BFLA shapes, and the rest of the `web-*` family
