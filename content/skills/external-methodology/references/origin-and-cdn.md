# Origin Identification Behind a CDN/WAF

Scope/ROE: learn whether an **in-scope** application can be reached around its CDN/WAF and where
the real server sits; evidence the "origin not locked down" finding.
A candidate origin address outside the scoped CIDRs is a `new-host`/`scope` question: record it and stop until
approved (`rules/core.md` §1). The CDN's own edge addresses are third-party infrastructure: you send the client's
traffic through them as any user would; you do not scan or stress them.

## Prerequisites

- The fronted hostname is in scope and its addresses fall in a CDN/WAF provider range (published lists in
  `references/asm-inventory.md` § Stage 2. Resolve and class) or its response headers name the provider (`Server: cloudflare`, `CF-RAY`,
  `X-Amz-Cf-Id`, `X-Served-By`, `Via`).

## Candidate sources (passive first; each yields a hypothesis)

1. **Non-proxied sibling records** — `mail.`, `smtp.`, `ftp.`, `vpn.`, `cpanel.`, `direct.`, `origin.`, `dev.`
   names and the MX/SPF `ip4:` ranges often sit on the origin netblock. SPF `ip4:` entries are the client's own
   published statement of address space: read them with `dig +short TXT example.com`.
2. **Historic DNS** — passive-DNS datasets (operator-keyed) show the A record from before the CDN was introduced.
3. **Certificate search** — scanner datasets indexed by certificate fingerprint, subject CN or SAN return the
   addresses that serve the same certificate; discard addresses inside CDN ranges.
4. **Content fingerprint** — favicon hash, `<title>`, an app-specific header or ETag pattern searched in scanner
   datasets.
5. **Leaked internals in responses** — error pages and headers that name an upstream host or private address
   (`X-Backend`, `Server` banner on a 502). Treat as a lead, not an address.
6. **Mail from the application** — with a *provided* test account, a password-reset message sent to your own
   mailbox carries `Received:` headers naming the application server. Triggering it is a `state-change` on the
   test account; use only an account the engagement gave you.
7. **Cloud-native names** — default hostnames of the provider's compute/load-balancer services found in CT/DNS
   → `skill_load('cloud-methodology')`.

Record every candidate with `record_map` (`source`, `observed_at`, `confidence`).

## Validation by direct connection (no payloads)

Only for a candidate that is in scope or approved. Ask the candidate for the fronted site with the right SNI and
Host, then compare it with what the CDN returns. A scout does it in one `request` call, the second time with `at` the
candidate; a handler types it:

```bash
H=www.example.com; C=203.0.113.10        # fronted hostname, origin candidate
echo "# anonymous: GET https://$H/ via CDN";  curl -sk -o /dev/null -w '%{http_code} %{size_download} %{redirect_url}\n' https://$H/ 
echo "# anonymous: GET https://$H/ direct to $C"
curl -sk --resolve $H:443:$C -o /dev/null -w '%{http_code} %{size_download} %{redirect_url}\n' https://$H/
curl -sk --resolve $H:443:$C -D - -o /dev/null https://$H/ | grep -iE '^(server|etag|last-modified|set-cookie|x-)'
openssl s_client -connect $C:443 -servername $H </dev/null 2>/dev/null | openssl x509 -noout -subject -fingerprint -sha256
```

An origin is **confirmed** when status, body size or title, cookie names and certificate fingerprint agree with
the CDN-served response for the same URL. A candidate that serves a different site, a default page or a
certificate for another organisation is a shared-hosting neighbour: stop, record it as third-party, never test
it. One request per check, no scanning of the candidate's other ports unless it is now in scope.

## The finding: origin not locked to the CDN

If an origin answers the application to a non-CDN source (your pod), the WAF, bot rules, rate limits and DDoS
shield are bypassable by anyone who learns the address. Evidence: the paired CDN/direct outputs above, with the
request line printed before each response (`rules/core.md` §3). Verdicts to record on the host:

| Verdict | Meaning |
|---|---|
| `origin-locked` | Direct connection refused/dropped/403 from a non-CDN source; the origin only serves CDN traffic |
| `origin-confirmed` | Direct connection serves the application: exposure finding, address recorded |
| `origin-unknown` | No credible candidate after the passive sources; say which sources were exhausted |

Remediation to cite: restrict origin ingress to the CDN's published ranges at the network edge, require mutual
TLS from the CDN (for example Cloudflare Authenticated Origin Pulls,
`https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/`), a private tunnel from
origin to CDN, or a secret request header checked at the origin; rotate/renumber an exposed origin.

## Negative controls and false positives

- A 403/captcha from the direct address can be the origin's own WAF, not a lock: confirm with a request that has
  no Host/SNI match (should differ) before declaring `origin-locked`.
- Same-looking pages on multi-tenant hosting: certificate fingerprint and application-specific cookie names
  settle it; title alone does not.
- Anycast/CDN addresses discovered historically may now be someone else's; check current ownership before any
  request.

## Edge mitigation is not origin remediation

A WAF, CDN rule or reverse proxy blocking a probe (403, challenge page, stripped header) protects only traffic
that passes through that edge. Record the difference in the verdict rather than collapsing both into "fixed":

- **mitigated** — the origin itself refuses the probe or the vulnerable feature is off there; evidence comes from
  the origin or from the operator's configuration.
- **edge-mitigated (origin unverified)** — the probe is blocked by an edge filter, and no evidence shows that only that edge can reach the origin. Add the edge fingerprint and the path that reached the filter; the residual finding stays
  open until the origin is checked. If scope includes the origin address (see above), run the same probe against it
  and settle on that result; otherwise leave the origin unverified and name what is missing.

## What stays out

Request floods, cache-busting loops, origin load tests and WAF-rule fuzzing from the origin address are not part
of origin identification. WAF behaviour testing is `skill_ref('web-config', 'infra-proxy')`; once the origin is
confirmed and in scope, application testing may run against it with the same rate limits.

**Completion**: each in-scope CDN-fronted host has one of the three verdicts, the sources tried, and, for
`origin-confirmed`, the paired evidence files.
