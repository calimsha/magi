# Subdomain Takeover & Cloud Storage

## Subdomain Takeover (WSTG-CONF-08)

Objective: find DNS records (CNAME typically, also A/MX/NS/TXT) pointing at a resource that no longer exists, then claim it.

Two patterns: a migration leaves the old record pointed at a deprovisioned third-party resource (e.g. `coderepo.victim.com` → deleted GitHub Pages site), or a CNAME points at an expired domain anyone can register.

```bash
# 1. Enumerate subdomains
subfinder -d <TARGET> -o subdomains.txt

# 2. Fingerprint-based detection against known-vulnerable-service responses
subzy run --targets subdomains.txt
nuclei -l subdomains.txt -t http/takeovers/

# 3. Manual validation before reporting (don't claim it during validation)
dig CNAME <SUBDOMAIN>.<TARGET>
curl -i http://<SUBDOMAIN>.<TARGET>
# compare the response against the fingerprint DB:
# https://github.com/EdOverflow/can-i-take-over-xyz
```
Cloud patterns: **S3** — CNAME to a deleted bucket returns `NoSuchBucket`; anyone can recreate that bucket name in any AWS account. **Azure** — dangling CNAME to a deprovisioned App Service/Traffic Manager endpoint, reclaimable via another subscription. **GCP** — same for Cloud Storage/Firebase Hosting.

NS-record takeover is rarer but highest-impact (control of the whole DNS zone). Remediation: remove the dangling record; monitor continuously.

### Fingerprints and verification records

Check a candidate's response body and certificate by hand against provider strings: GitHub Pages (`There isn't a GitHub Pages site here.`), GitLab Pages (404 body plus a `gitlab` cookie), Heroku (`No such app`), Vercel (`The deployment could not be found on Vercel.`), Netlify (`Not Found - Request ID:`), Surge (`project not found`), Webflow, Shopify (`Sorry, this shop is currently unavailable.`), Fastly (`Fastly error: unknown domain`), S3 website (`<Code>NoSuchBucket</Code>`), S3 REST (`PermanentRedirect` to another region), CloudFront (403/400 `The request could not be satisfied`), Azure App Service (default 404 unless the custom domain is verified), Azure Traffic Manager (NXDOMAIN on the `*.trafficmanager.net` target), Akamai (`Reference #…` from `AkamaiGHost`). A certificate whose CN/SAN is the provider's default host (`*.amazonaws.com`, `*.azurewebsites.net`) instead of the subdomain is a generic edge answer, not proof of a claimable resource.

Residual TXT records show what binding existed or is still enforced: `asuid` (Azure), `_dnsauth` (CDN/hosting), `_github-pages-challenge`. Read them before assuming a provider will accept a bare custom-domain claim; many now require that record and reject a claim without it, while grandfathered bindings may still accept one.

### Before claiming: what the scope allows

Claiming a third-party resource (bucket, Pages project, CDN alternate domain, registration of an expired parent) is an action on infrastructure the client does not own. Confirm the engagement authorises register-and-claim on that provider and name the resource to claim in the request; an out-of-scope registration is a `scope` question to record, not to perform. Host an ownership-proof page carrying a random marker, never a phishing page.

A candidate is worth a claim only when the exact resource name can be acquired: the provider's naming policy does not reserve it, the required TXT challenge is absent or the provider does not enforce it, and the deletion is recent enough that a race against the owner's cleanup is plausible. A wildcard CNAME to a shared CDN with several origins can make a host look dangling when it is served by a fallback (`wildcard-shadow`): record it as such, not as a takeover.

### Impact proofs after a successful claim

One proof per impact class is enough:

- **DNS delegation (orphaned NS)** — the child zone's NS hostnames sit under an expired parent domain. Registering the parent and serving the same NS labels puts every record under the delegated subzone under your control. Verify through public recursive resolvers (`dig @8.8.8.8 poc.<delegated> A`). Without scope to buy domains, record the orphan as a finding and stop short of claiming it.
- **Mail (dangling MX)** — binding the exact subdomain as a receiving domain on a decommissioned mail provider lets a tester-sent message arrive; prove with one message addressed to a marker mailbox, record the envelope and SPF/DKIM/DMARC posture, and do not read any other mail.
- **OAuth/SSO callback** — when the taken-over host is an allowlisted `redirect_uri`, `post_logout_redirect_uri` or SSO callback, point a handler on the claimed resource at the callback path and show that the authorization response's `code` (or token fragment) reaches it. Stop at one redacted code/token and the IdP configuration; do not enumerate data.
- **Cookie scope** — a session cookie set for `Domain=.target.tld` is sent to every subdomain. Log one redacted cookie arriving at the claimed host from a browsing test account; the same applies to CORS suffix allowlists and CSP `script-src https://*.target.tld`.
- **CT/TLS** — when scope permits issuing a certificate, a domain-validated certificate for the victim host produces a CT-log entry under the subdomain; inexpensive evidence independent of how the provider serves content.
- **Cache poisoning** — only where the engagement authorises cache testing; otherwise record the chain as an impact of the takeover without injecting into the cache.

### Trust consumers beyond dangling DNS

The same ownership-continuity question applies to any external name a deployed consumer still trusts: update/package indexes and installers, JavaScript/CSS imports under a CSP allowlist, expired MX/recovery/vendor domains, OAuth/CSP/CORS allowlist entries on retired hosts, hardcoded C2/telemetry/RDAP/keyserver names. For each, record the consumer (version/deployment), the embedded logical name, its resolution chain, current owner/controller, the content or protocol it accepts, and the privilege/trigger behind that consumption. Show that an in-scope consumer still live resolves it and what it would accept.

Proven levels, highest recorded per consumer:

| Level | Evidence |
|---|---|
| Signal | Look for NXDOMAIN, a lapsed registration, a provider tombstone or a vanished package/resource |
| Registry confirmation | The registrar, provider or package index states that the exact name or resource is free to register or bind |
| Tester control | A tester with authorization holds the namespace, provider binding, resource or registrable domain |
| Identity proof | The required DNS record, custom host binding, TLS certificate, auth or protocol handshake completes |
| Live consumer | An in-scope consumer that is still live reaches the endpoint the tester holds and accepts what it returns |

A 404, NXDOMAIN or `NoSuchBucket` response alone proves nothing about claimability: registries may reserve names, require ownership proof, or give private resources the same answer; read each provider's registration policy separately. Before acquiring anything that can receive real third-party traffic, define written authorization, accepted protocols, collection minimization/retention, and non-interaction rules: no commands, no authentication attempts, no payload delivery, and never collect or use received secrets; aggregate metadata or a canary controlled by the tester is preferred. The full discovery/extraction and sinkhole-handling text is in `skill_ref('external-methodology', 'safe-proof')`.

## Cloud Storage Misconfiguration (WSTG-CONF-09)

Objective: confirm cloud storage backing the app enforces access control (S3 buckets default private; object- and bucket-level public grants are common misconfigurations).

```bash
# Read test
curl -X GET https://<bucket>.s3.<region>.amazonaws.com/<object>
# Write test
curl -X PUT -d 'test' https://<bucket>.s3.<region>.amazonaws.com/test.txt

# AWS CLI variants
aws s3 ls s3://<bucket-name>                          # public listing?
aws s3 cp test.txt s3://<bucket-name>/test.txt         # public write?
aws s3 rm s3://<bucket-name>/object-to-remove          # public delete? (destructive)
```
Find bucket URLs in HTTP responses (`<img src="https://bucket.s3...">`), page source, or JS bundles. `AccessDenied` on write = restricted; a successful `upload:` response = public write, a real finding.

## Next steps

- Public listing, read or write confirmed on the bucket/container the app uses → the storage reference for the provider that URL names: `skill_ref('cloud-aws-methodology', 'storage-data')` (S3), `skill_ref('cloud-azure-methodology', 'storage-blob')` (Blob), `skill_ref('cloud-gcp-methodology', 'storage-data')` (GCS).
