# WebSocket Testing

A WebSocket endpoint (`ws://`/`wss://`) upgrades an HTTP handshake and then carries bidirectional frames with the application's own authentication and authorization. The frequent gap is that authentication happens once at the handshake (or first message) and each later frame is trusted. Cross-site WebSocket hijacking (the missing `Origin` check on the cookie-bearing handshake) is in `skill_ref('web-client-side', 'messaging-storage')`.

## Handshake

The upgrade is an HTTP GET:

```http
GET /ws HTTP/1.1
Host: <TARGET>
Origin: https://<TARGET>
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGVzdA==
Sec-WebSocket-Protocol: graphql-transport-ws
Cookie: session=<...>
Authorization: Bearer <...>
```

`101 Switching Protocols` upgrades; any other status rejects. Browsers send cookies on the handshake and cannot set arbitrary headers on `new WebSocket()`; a `Sec-WebSocket-Key` can be any base64 value when probing with `curl`. If `wss://` is used, the TLS checks in `web-crypto` apply to the same connection; test both `ws://` and `wss://` if both answer.

## Discovery and fingerprint

Common paths: `/ws`, `/websocket`, `/socket`, `/sockets`, `/realtime`, `/streaming`, `/push`, `/events`, `/socket.io/`, `/sockjs/`, `/signalr/`, `/pusher/`, `/graphql`, `/subscriptions`, `/api/ws`, `/api/realtime`. Search the JS bundle for `wss?://` and `new WebSocket(`.

| Signal | Stack |
|---|---|
| `/socket.io/?EIO=4&transport=polling` | Socket.IO |
| `Sec-WebSocket-Protocol: graphql-transport-ws` or `graphql-ws` | Apollo / GraphQL subscriptions |
| `Sec-WebSocket-Protocol: actioncable-v1-json` | Rails Action Cable |
| `POST /hub/negotiate` returns a connection token; legacy answers `/signalr/negotiate` with `/signalr/hubs` | ASP.NET Core SignalR / legacy SignalR |
| `phx_join`, `postgres_changes` payloads | Phoenix Channels, Supabase Realtime |
| `pusher:subscribe` payloads | Pusher-compatible |
| `mqtt` / `stomp` subprotocols | MQTT-over-WS / STOMP-over-WS |

Tool preference: `curl` for the handshake; `websocat` (request via `tool_request` if not on PATH) or Python `websockets` if present for frames. If no client exists, hand back the prerequisite; do not write a replacement client.

## Attack matrix

1. **Per-message authentication.** Authenticate as A at `connection_init`/first message, then send a subscription or action naming B's channel/object. Receiving B's events proves authorization is checked only at the handshake. Also test dropping the credential after the first accepted frame and check whether the next message is refused.
2. **Token in the URL.** `?token=`, `?access_token=`, `?auth=` in a `101` response means the server reads the credential from the query string. It lands in proxy/CDN access logs, browser history and `Referer`; file as token-in-URL disclosure with one log line as evidence.
3. **Subprotocol confusion.** Offer both `graphql-transport-ws, graphql-ws` (or two application protocols); servers that pick first vs last can route the same frames to a legacy handler with different auth. Try an unexpected subprotocol and an empty one; a 101 that accepts an unrequested protocol is worth recording.
4. **Frame fragmentation and opcode abuse.** RFC 6455 permits fragmented messages (TEXT with FIN=0 followed by CONTINUATION with FIN=1). Imbalanced or interleaved fragments, text/binary opcode mixing and control frames in the middle can produce different reassembly across stacks; compare the server's echoed/handled result to a single-frame control. Lab or non-disruptive single probes only.
5. **Nested-JSON smuggling.** Payloads that embed serialized JSON as a string (`{"channel":"public","data":"{\"_internal_route\":\"admin.deleteUser\"}"}`) trick a server that re-parses and re-serializes the inner JSON without re-validating. Test on your own session with a benign route name first.
6. **STOMP and MQTT-over-WS destination injection.** Subscribe or send with a destination not bound to your principal (`/topic/users.*`, `/topic/admin.commands`, MQTT `#`/`+` wildcards). A subscription that yields another user's topic or an accepted admin action is the proof.
7. **Socket.IO admin namespace.** The Admin UI is the hosted page at `https://admin.socket.io`, which connects to the `admin` namespace created server-side by `@socket.io/admin-ui`'s `instrument()`; there is no HTTP dashboard at `/socket.io/admin` (a GET there only returns an Engine.IO handshake error). Connect a Socket.IO client to the `admin` namespace on the normal Socket.IO endpoint, using the credentials its `instrument()` auth configuration expects; unauthenticated or ordinary-user access to admin events is the finding. The polling fallback `/socket.io/?EIO=4&transport=polling` is plain HTTP and sometimes skips the checks the WS path applies.
8. **SignalR hub enumeration.** `GET /signalr/hubs` lists hubs and methods when exposed. A method the caller is not authorized for, or a hub that answers without the per-method check, is the gap.

## Per-engine probes

- **GraphQL subscriptions**: `connection_init` with and without credentials, then `subscribe` with a `subscription` operation for another owner's id or an unfiltered firehose event. Full GraphQL authz/directive checks: `references/graphql.md`.
- **Phoenix / Supabase Realtime**: send a `phx_join` frame for `realtime:public:<table>` with `postgres_changes`; verify whether the channel join enforces RLS/auth and whether `access_token` can be dropped or swapped after joining. Supabase REST/RPC parity: `skill_ref('cicd-methodology', 'thin-platforms')`; Firebase RTDB: `skill_ref('cloud-gcp-methodology', 'firebase-dataml')`.
- **Socket.IO**: connect with an event emitter on `/socket.io`, emit a subscribe/join event naming another room or the admin namespace, and capture events received. Polling-only transport may behave differently from websocket transport; test both.
- **Rails Action Cable**: subscribe to `ActionCable` channels with a connection identifier/session of your own and other channel ids; authorization belongs in the channel, not only the connection.

## Validation and false positives

Keep the handshake request/response (`101` headers, negotiated subprotocol), the exact frames sent and received, and the control frame for your own channel. A finding is a difference from the control: another principal's event, an action your role may not take, or a credential accepted through the URL while the header path is rejected. False positives: `Origin` strictly checked and cross-origin returns 403 (CSWSH not present); per-message auth confirmed by removing credentials after the first frame; admin UI behind admin authentication; SignalR hub list exposed but each method performs its own authorization check; a URL token that changes every session and leaves no log entry (unusual; verify the log first).

Hardening to cite: validate `Origin` against an exact allowlist on every handshake, authorize every message against the principal, never put bearer tokens in URLs, bind subscriptions/topics server-side to the authenticated identity, require a single unambiguous subprotocol, disable the Socket.IO admin UI and SignalR hub metadata in production, and enforce per-principal destination ACLs for STOMP/MQTT.

## Next steps

Per-message authz gaps chain with `web-authz` (IDOR/access control) and `web-api` `owasp-api-top10`; token-in-URL goes to `web-session`. GraphQL subscription gaps stay in `references/graphql.md`. Cookie-bearing handshake without Origin stays with `skill_ref('web-client-side', 'messaging-storage')`.
