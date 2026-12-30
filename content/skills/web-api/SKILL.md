---
name: web-api
description: "Test REST, GraphQL and gRPC APIs for object/function authorization, data exposure, schema discovery and protobuf flaws. OWASP WSTG API testing (WSTG-APIT-01 to 04, 06, 07, 09, 10, 99) and OWASP API Security Top 10 2023 routing (API4 resource consumption, API6 sensitive business flows, API9 inventory, API10 unsafe consumption/inbound webhooks) — API technology overview (REST/SOAP/GraphQL/gRPC), API reconnaissance (documentation discovery, JS bundle/source-map mining, GitDorking, Wayback URLs, active fuzzing with Kiterunner), Broken Object Level Authorization (BOLA/IDOR), excessive data exposure (over-serialization, mass assignment, GraphQL field-level exposure), Broken Function Level Authorization (BFLA/privilege escalation), full GraphQL testing (GET/content-type CSRF, subscriptions, directives, APQ, introspection, field-suggestion schema leakage, authorization bypass, injection, DoS via nested queries, batching attacks, alias-based denylist bypass), and gRPC/protobuf testing (server-reflection enumeration, method-level authz via grpcurl, metadata-supplied identity spoofing, proto3 field-presence guards that silently do not run, per-message authorization on streams, transcoding gateways), plus gRPC-Web (grpc-web/grpc-web-text frames, Envoy translation layer, header-trust and CORS), GWT-RPC (GWTMap method recovery, per-method authz, serialization policy, deserialization exposure) and Server-Sent Events (EventSource auth, per-event tenant leakage, CORS, cache). Use when the target exposes a REST, GraphQL, or other programmatic API surface, in addition to (not instead of) the rest of the WSTG skills. WebSocket handshake, Origin validation and CSWSH testing belongs in web-client-side."
cwe: [CWE-200, CWE-347, CWE-352, CWE-639, CWE-770, CWE-862, CWE-915]
---

# Web API — API Testing

Confirm scope before running anything active. Use alongside the rest of the WSTG skills (injection, auth, session).

**Operator-provisioned:** the gRPC workflow requires `grpcurl`. Check `command -v grpcurl`;
if missing, hand back the exact prerequisite (a working executable on the pod's PATH).
Workers never install it or write a replacement client (`rules/core.md` §5).

## Using the references

| Area | Reference |
|---|---|
| Routes still unknown, or a `swagger`/`openapi.json`, SPA bundle or source map to mine (APIT-01) | `references/recon.md` |
| An object ID to swap (BOLA, APIT-02), a response with more fields than the page shows (APIT-03), an admin route, or a method the page never sends, that a low role reaches (BFLA, APIT-04), extra body fields accepted (mass assignment, APIT-07) | `references/authorization.md` |
| A value the API server forwards into its own internal call (server-side parameter pollution) | `skill_ref('web-injection-other', 'parser-injection')` |
| GraphQL (`/graphql`, GraphiQL, "Did you mean" or "Query not present" errors; APIT-99): finding the endpoint, introspection and its filters, authz, injection, batching, query-cost limits, GET/form CSRF, subscriptions, directives, persisted queries, federation | `references/graphql.md` |
| SOAP (`?wsdl`, `.asmx`, `.svc`, a `SOAPAction` header): UsernameToken, signature wrapping, BinarySecurityToken, WS-Addressing, WS-Trust, SOAPAction confusion, hidden operations | `references/soap-ws-security.md` |
| WebSocket (a `101` upgrade, `/socket.io/`, `/signalr/`): per-message auth, token in URL, subprotocol confusion, frame abuse, STOMP/MQTT topics, Phoenix (CSWSH stays in `web-client-side`) | `references/websocket.md` |
| FastAPI/Starlette (`server: uvicorn`, a `422` with `{"detail":[{"loc":…`) or NestJS (`{"statusCode":401,"message":…`): Depends vs Security, Pydantic coercion, mounted sub-apps, guard and ValidationPipe gaps, microservice transports | `references/framework-fastapi-nestjs.md` |
| gRPC (port 50051, a `.proto` in a bundle or app; APIT-10): reflection, per-method/object authz, metadata identity, streams | `references/grpc.md` |
| gRPC-Web (browser transport): `application/grpc-web[-text]` frames, Envoy translation, native-route bypass, header trust, CORS | `skill_ref('web-api', 'grpc-web')` |
| GWT-RPC (`7\|0\|…` payloads, `.nocache.js`, `X-GWT-Permutation`): GWTMap method recovery, per-method authz, serialization policy, deserialization | `skill_ref('web-api', 'gwt-rpc')` |
| Server-Sent Events (`text/event-stream`/EventSource): stream auth, per-event tenant leakage, `Last-Event-ID`, CORS, cache, DoS gate | `skill_ref('web-api', 'sse')` |
| A page size or batch you can raise (API4, APIT-06), a purchase or sign-up flow worth automating (API6), an old version or host (API9), an inbound webhook (API10, APIT-09); OWASP API Top 10 2023 routing table | `references/owasp-api-top10.md` |
| API authentication mechanisms (APIT-05) | `skill_ref('web-auth', 'credentials-lockout')`, `skill_ref('web-session', 'tokens-hsts')` (JWT, key headers), `skill_ref('web-authz', 'oidc')` |

## Next steps

BOLA/BFLA are IDOR/privilege-escalation via an API — cross-reference `web-authz`. Excessive data exposure chains with `web-session` if leaked fields include tokens. The WebSocket handshake, `Origin` validation and CSWSH live in `web-client-side` (`skill_ref('web-client-side', 'messaging-storage')`); per-message and per-engine WebSocket tests are in `references/websocket.md`. SOAP services: `references/soap-ws-security.md`. For reading an API's source rather than probing it — resolver and RPC method inventories, per-message authorization, proto field-presence guards — see `code-audit-methodology` (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`). `web-methodology` covers the overall WSTG framework and report structure.

- A request or trace ID echoed in a response or listed in `Access-Control-Allow-Headers` → `skill_ref('web-injection-http', 'host-header')`.
- A mobile client sends an integrity token, App Attest fields (`keyId`, `attestationObject`) or Telegram `initData` → `skill_ref('mobile-methodology', 'server-trust-signals')`.
