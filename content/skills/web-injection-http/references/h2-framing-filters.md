# HTTP/2 Framing Past a Front Filter

A WAF or auth filter judges what has reached it. HTTP/2 sends headers and body as separate frames and has request forms HTTP/1.1 lacks, so the filter can decide on a different request from the one the backend runs. No desync is involved: framing attacks are in `http2-smuggling.md`.

Probe a route that does nothing with its input, with a harmless string the rule refuses. Get the control's block first.

## The verdict comes before the body

**Assumption:** the filter holds the whole request when it decides. A filter run out of process, or an auth subrequest, can be handed the headers while no body exists yet.

**Signal:** a block page or `403` that depends on body content; a proxy delegating to a WAF agent or external authorization; `Server`, `Via` or `x-envoy-*` showing an HTTP/2 proxy.

**Test:** the headers, a pause, then the body:
```bash
(sleep 0.5; printf 'q=<refused-string>') | curl -sk --http2 -X POST -T . -H 'Expect:' \
  -H 'Content-Type: application/x-www-form-urlencoded' --trace-ascii - --trace-time https://<target>/<route>
```
`-T .` reads stdin without blocking, so curl sends the headers and then waits for the body; with `-T -` a current curl reads the body first and sends both together. The test ran only if the trace shows `Send header` about half a second before `Send data`: if it does not, send HEADERS, sleep, then DATA from an HTTP/2 library. Control: the same command without `sleep`.

**Proof:** control `403`, delayed `200` and the backend got the body; or the filter's log says blocked while the client got `200`.

**Not it:** a proxy that buffers the body before inspecting or refuses a partial one; a path no rule covers.

**Siblings:** the string after padding past the inspection limit (64 KiB on some); as JSON instead of form data, where the body variable a rule reads can stay empty; an auth subrequest that never forwards the body.

## A protocol the rule does not name

**Assumption:** what the edge advertises and what its rules match is all it accepts.

**Signal:** ALPN offers only `http/1.1`; an ACL refuses `CONNECT` or matches the method; a WebSocket route behind the filter.

**Test:**
- `curl -skv --http2 https://<target>/ 2>&1 | grep ALPN`; where `h2` is not offered, send the HTTP/2 preface on that TLS connection anyway, with a client that ignores ALPN (curl does not). Of six proxies tested, HAProxy alone still spoke it.
- Extended CONNECT: `:method CONNECT`, `:protocol websocket`, `:path /<route>`. The proxy can turn it into `GET` with `Upgrade: websocket` before its method rule runs, so a rule that refuses `CONNECT` never sees it. Control: a plain `CONNECT`, with no `:protocol`.

**Proof:** an HTTP/2 answer from an edge that offered none; the plain `CONNECT` refused and the extended form answered, in the response or backend log.

**Not it:** a reset or `405`; the same block applied to both forms.

**Siblings:** classic `CONNECT` to a chosen authority (`desync-parsing-quirks.md`); the HTTP/3 edge of the same host.
