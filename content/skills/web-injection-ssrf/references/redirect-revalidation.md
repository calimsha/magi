# SSRF — Redirects, Revalidation, Loops, Rebinding and Loopback Encodings

Extends `filter-bypass.md`. Question: *the filter checks the URL you submit — does it re-run on every hop and every resolution?* Redirect following is the most common way an "allow-listed" or "no internal IP" check still lets an internal fetch through, and a way to make a blind SSRF show its response. All hosts below are **yours** (an approved callback host or a redirector you operate on an allocated listener port); the internal target in each probe is a harmless in-scope resource, and cloud-credential responses trigger the stop-and-route rule in `metadata-endpoints.md`.

## Step 1 — Does the fetcher follow redirects, and how far?

1. Give the sink `https://<redirector>/r1` that answers `302 Location: https://<redirector>/r2`, and `/r2` answers `200` with a unique body. Record hits at both. Two hits = redirects followed; also note the second request's headers (method, `Authorization`, `Cookie`, `Referer`, `User-Agent` — the client library fingerprint).
2. **Max redirects**: chain 3, 5, 10, 21, 30 hops (each hop a distinct URL). The hop at which the fetch fails and the error text are the library's `MAX_REDIRECTS` behaviour and are used in Step 4.
3. **Status-code semantics**: `301/302/303` typically turn `POST` into `GET`; `307/308` keep method and body (a body-carrying SSRF, e.g. to an internal JSON endpoint). Test each code once.

## Step 2 — Is every hop revalidated?

| Probe (redirector → Location) | Reading |
|---|---|
| allowed host → **another owned host not on the allow-list** | allow-list checked only on the submitted URL if the second host is hit |
| allowed host → internal IP literal / `localhost` (use a harmless, in-scope service, e.g. a health endpoint) | the block-list/IP check is not re-run per hop if the internal response/behaviour appears; denial vs timeout differs from a plain direct request when it is re-run |
| external host → **different scheme** (`Location: ftp://…`, `gopher://<owned>:<port>/`, `file:///etc/hostname`) | libcurl follows only protocols in `CURLOPT_REDIR_PROTOCOLS` (default HTTP/HTTPS/FTP/FTPS in current libcurl), many HTTP libraries refuse scheme changes; a followed scheme change turns the SSRF into the scheme matrix in `schemes-escalation.md` |
| `Location` with a relative/odd form (`//owned`, `/\owned`, `Location: http:owned`) | validator and client resolve differently |
| allowed host → same host, **different port** or alternative encodings of the same host | port/host normalisation checks |
| open redirect **on the allowed domain** → internal target | chaining without needing your own redirector (`filter-bypass.md`) |

A robust defence: the validator resolves the name, **pins** the IP, connects to that IP, and repeats the full validation (scheme, host allow-list, IP class, port) for each redirect, with redirects limited. Name each missing step in the finding.

## Step 3 — Make a blind SSRF visible: the redirect-loop technique

Some applications show **no** body on a normal 200 but return the full response on an error state; a redirect chain that **ends in an error state of the fetching code** (too many redirects handled by the application, not the library) can make the app echo the whole chain including the final `200 OK`.

Method (bounded, your redirector only):
1. From Step 1 you know whether the app follows redirects and the failure behaviour at hop *N*. Also test which **status classes** make the app echo the upstream response (a `500` from your server, a `401`, odd `3xx` codes).
2. Host a redirector that walks status codes (`301`, `302`, `305`…`310`, `307`, `308`) across **≤10 hops** then redirects to the harmless internal URL you are authorised to read; record whether the application's response now includes the chain and the final body.
3. Stop at the first successful disclosure of a harmless internal page. If the internal target is a cloud metadata endpoint that returns credentials, stop and route (`metadata-endpoints.md`): the technique is the *finding*; the credential body is evidence to protect, not to use.
4. **Negative control**: with the same chain ending at your own 200 page, the app shows the normal (non-echo) response.
No high-rate looping, no endless loops, and no pointing the chain at third-party hosts.

## Step 4 — DNS rebinding and TOCTOU

- **When**: the filter resolves the host and checks the IP, and a separate component resolves again for the fetch. Confirm the gap first: a name you control with a very short TTL whose answer you change between your own two lookups; check whether the sink's two resolutions differ in your DNS log (timestamps and resolver IPs).
- **Tooling**: self-host a rebinding service (for example `nccgroup/singularity`, or an authoritative DNS server you operate that answers alternately) on harness-allocated ports; public rebinding services (`rbndr.us`-style) use a third-party resolver, so only where third-party callback services are allowed. Verify the tool is on the pod (`command -v`) and hand back the prerequisite if missing.
- **Methods**: alternating A records with TTL 0/1; two A records in one answer (resolver round-robin); CNAME to a name that alternates; use an address that passes the first check (public) and a second answer in the blocked range for the fetch.
- **Defence check**: IP pinning/resolve-then-connect-by-IP, redirect revalidation, and egress filtering (proxy/firewall allow-list) defeat it; record which are present.
- Caches vary: JVM caches DNS (`networkaddress.cache.ttl`), Node/Go/curl re-resolve per connection unless pooled, browsers pin for ~1 minute.

## Step 5 — Extra loopback/internal spellings (after `filter-bypass.md`)

`0` and `0.0.0.0` (route to the local host on Linux/macOS), `[::]`, `[0:0:0:0:0:0:0:1]`, `127.1`, `127.000.000.1`, `localhost.` (trailing dot), `LOCALHOST`, hostnames that resolve to `127.0.0.1` by design (for example names under public wildcard-DNS services — only where third-party DNS is permitted), `http://[::ffff:7f00:1]`, `http://0x7f000001/`, `http://017700000001/`, the `169.254.169.254` forms (`0xa9fea9fe`, `2852039166`), IPv6 metadata address `fd00:ec2::254` (AWS, IPv6-enabled), and mixed separators (`127。0。0。1` with fullwidth dots → `skill_ref('web-injection-other', 'unicode-parser-differentials')`). Generate and fuzz systematically with `recollapse` rather than listing by hand (operator-provisioned; see the SKILL.md tools note).

## Completion

Record: redirect behaviour (followed? max hops? status semantics, headers forwarded), which hops were revalidated, the loop-technique result and its negative control, rebinding gap evidence (two resolutions, differing answers), the exact harmless internal resource read, and the remediation (pin the IP, revalidate each hop, cap redirects, egress allow-list, block unsafe schemes).
