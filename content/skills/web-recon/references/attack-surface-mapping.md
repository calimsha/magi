# Attack Surface, Entry Points & Architecture Mapping

## Attack Surface Identification (WSTG-INFO-04)

Enumerate every application/domain/vhost/port tied to the target; IP-to-app is rarely 1:1 on shared infra.

Hidden apps get missed three ways: **non-standard base URLs** (`example.com/app1`, `/app2` with nothing meaningful at `/`), **non-standard ports** (anything beyond 80/443), **virtual hosts** (one IP serving multiple DNS names via the HTTP `Host` header, invisible unless you already know the other hostnames).

The harness's runs cover a first pass of the three: open ports are on your row's map and in `ports.tsv` (`ports-all.tsv` where all 65,535 ran), the UDP ones in `ports-udp.tsv` where a step names them, the names of one list under the host's domain in `vhosts.tsv`, and the paths of one list, `common.txt`, are the `seen=discovery` lines of `inputs.tsv` (read either with `artifact_query`). The recipes below are for what they leave out: the ports past those lists where the task or a step names them, other words, a directory, a virtual host or a second domain the list was not tried under, an origin with no line.

In `vhosts.tsv` a line `differs` is a name the port answers in a way of its own (also a fact of your row's map, `<url> (Host: <name>)`), `known` is the name your target goes by, whose inputs have steps of their own, so no find, `same` gets the answer every unknown name gets, `no answer` gave none, and `not asked: …` was left out for the scope or because a CDN answers there. A table of `same` alone is a site that answers every name alike: there is none to look for with that list. A line `differs` leaves the step `vhosts` to you: judge each such name by its status, length and location, and by its page where the scope lets you ask for it; one that is a site of its own, no error page or redirect of the front end, record with `record_map` as a hostname of the host, where the map has it not yet. A name found is no scope: the scope decides.

**Non-standard URLs**: check for directory listing misconfig, search
`site:<target>` for pages not linked from the main nav, dictionary-guess
common paths (`webmail`, `admin`, framework-specific admin consoles).

**Non-standard ports** — full port sweep with service detection:
```bash
nmap -Pn -sT -sV -p0-65535 <TARGET>
```
Any `http`/`http-alt`/TLS-wrapped service on an unusual port is a candidate; confirm manually (`curl`/browser), not by the nmap service guess.

**Virtual hosts / DNS enumeration** — passive first (doesn't touch the
target), then active:
```bash
# Passive — public records, no target interaction
dig <TARGET> ANY
host -t ns <TARGET>
# Certificate Transparency logs — often surfaces dev/staging/admin hosts
# not referenced anywhere else
# https://crt.sh/?q=%25.<TARGET>

# Active — touches target DNS infra, logs may capture this
amass enum -d <TARGET>
subfinder -d <TARGET>
dnsrecon -d <TARGET>
fierce --domain <TARGET>

# Zone transfer attempt (rarely honored today, still worth trying)
host -l <TARGET> <NAMESERVER>
```
**Digital certificates** — CN/SAN fields on a live cert often list every
hostname it covers:
```bash
openssl s_client -connect <TARGET>:443 </dev/null 2>/dev/null | \
  openssl x509 -noout -text | grep -E 'DNS:|Subject:'
```
Certificate Transparency logs (crt.sh) also show retired subdomains. Validate every discovered hostname resolves and is in scope before testing it.

**Reverse-IP / web-based DNS search services** (MxToolbox, DNSstuff) approximate a zone transfer from passive data when a direct one is refused.

**Virtual-host fuzzing by hand** (another list or domain than the run's; hosts that share an IP and have no public DNS record; an active, `noise`-gated step: state the wordlist size and rate). A page that writes the asked name into itself changes length with each name, so a filter by size or `-ac` finds everything or nothing there: compare the pages with the name taken out. Baseline first: request the IP with a random `Host:` value and note the response status/size/word count, then filter that out:
```bash
curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' -H "Host: nonexistent-$RANDOM.<TARGET>" https://<IP>/
ffuf -u https://<IP>/ -H 'Host: FUZZ.<TARGET>' -w /opt/lists/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs <BASELINE_SIZE> -rate 20
gobuster vhost -u https://<IP> --domain <TARGET> --append-domain -w /opt/lists/seclists/Discovery/DNS/subdomains-top1million-5000.txt   # gobuster ≥3.2 needs --append-domain
```
A hit is a different status, size or title from the baseline *and* a page that is plausibly the named application; a wildcard front end returning the same page for every name has no vhosts to find (record that). Requests that name a hit in the `Host` header go on as they are; a tool that connects by the name (a browser, `curl https://<name>/`) needs it in scope first.

**API and storage host discovery.** From certificate transparency, DNS and JavaScript, collect `api*`, `*-api`, `graphql*`, `dev`/`staging`/`sandbox`/`partner`/`mobile` hostnames, and storage names embedded in pages and bundles (`<bucket>.s3.amazonaws.com`, `*.blob.core.windows.net`, `storage.googleapis.com/<bucket>`, `*.digitaloceanspaces.com`). Each host goes into the API inventory (`skill_ref('web-api', 'owasp-api-top10')`, API9) and each bucket into the permissions check (`skill_ref('web-config', 'takeover-cloud')`); do not open or list a bucket during recon beyond the one unauthenticated request that shows it exists. A URL carrying `X-Amz-Signature`, `X-Goog-Signature` or `Key-Pair-Id` is a signed URL: `skill_ref('cloud-aws-methodology', 'storage-data')`.

## Application Entry Point Identification (WSTG-INFO-06)

Catalog every parameter/header/injection point before testing begins. The catalogue of paths and parameter names is `inputs.tsv` with the `known endpoints` tables (`artifact_query`; one line for an origin, method, path and set of names).

For what it lacks (behind a login no run as an account holds, hidden fields of a flow, headers, cookies, the steps after a change), walk the application through an intercepting proxy (Burp/ZAP), and log for every request: page/endpoint, request type (GET/POST/PUT/DELETE/WebSocket), auth state, TLS, multi-step-flow position, and every parameter — in the query string, in the POST body (including **hidden form fields**, which often carry state/price/quantity data never meant to be user-editable), in custom headers (e.g. `debug: false`), and in cookies.

```http
GET /shoppingApp/buyme.asp?CUSTOMERID=100&ITEM=z101a&PRICE=62.50&IP=x.x.x.x HTTP/1.1
Cookie: SESSIONID=Z29vZCBqb2Igc...
```
Every one of `CUSTOMERID`, `ITEM`, `PRICE`, `IP`, and the cookie value is a candidate injection/tamper point; a client-supplied `PRICE` gets a business-logic tamper test.

On responses: note `Set-Cookie` events, 3xx/403/500 status codes on
unmodified requests (baseline for later diffing), and unusual headers
(`Server: BIG-IP` implies load balancing, meaning a vuln might only be
reachable on some backend nodes).

**OWASP Attack Surface Detector** (ZAP/Burp plugin + CLI; not in the image: operator-provisioned) statically finds endpoints + parameter types directly from source code, including endpoints a spider would never find (unlinked routes, unused optional params):
```bash
java -jar attack-surface-detector-cli-1.3.5.jar <source-path> -json
```


## Execution Path Mapping (WSTG-INFO-07)

Black-box testing can't cover every code path: record what was discovered and tested, never claim exhaustive coverage. Approaches: **path coverage** (each decision branch; grows exponentially), **data-flow/taint analysis** (track externally-controlled data; most useful for injection), **race testing** (concurrent requests on the same data).

The initial link/endpoint map is `inputs.tsv` (`q="seen=link"`, `seen=script`, `seen=form`) and the `known endpoints` tables, which hold the operations of an OpenAPI description. A ZAP Ajax Spider (a JS-heavy SPA) is for what the crawl cannot render; layer manual walkthroughs on top for anything behind auth or multi-step flows a spider can't complete. Record discovered paths + screenshots in a tracking sheet — this becomes the coverage evidence for the report.

## Application Architecture Mapping (WSTG-INFO-09)

Map the component stack and what is in scope; third-party components are out of scope by default.

**Hosting model** signals: PaaS (custom platform domains like
`*.azurewebsites.net`; infra testing is normally out of scope since the app
owner doesn't control it), Serverless (AWS Lambda often reveals itself via
`X-Amz-Invocation-Type`/`X-Amz-Log-Type`/`X-Amz-Client-Context` headers;
Azure Functions less obviously via `Server: Kestrel`), Microservices
(inconsistent error-message languages/stacks across endpoints behind one
gateway is a tell).

**Static storage** — predictable domain patterns identify the provider
directly: `BUCKET.s3.amazonaws.com` / `s3.REGION.amazonaws.com/BUCKET`
(S3), `ACCOUNT.blob.core.windows.net` (Azure Storage) — these are common
sources of exposed files, worth a dedicated bucket-permissions check.

**Database guessing** when not directly confirmable via port scan or error
message: Windows/IIS/ASP.NET → often MSSQL; embedded systems → often
SQLite; PHP → often MySQL/PostgreSQL; Oracle APEX → Oracle.

**Authentication backend** — `WWW-Authenticate: Basic` = server-level/
htaccess auth; `WWW-Authenticate: NTLM` or a `DOMAIN\username` field =
Active Directory/LDAP-backed; `WWW-Authenticate: Negotiate` = Kerberos
too, and a held ticket signs in (`skill_ref('ad-methodology', 'kerberos')`
§ A Kerberos ticket to a website); OAuth/OIDC/SAML redirect flows = SSO.

**Reverse proxy** — a `Server` header that doesn't match the backend
technology (e.g. `nginx` fronting an ASP.NET app) is the tell, and this
mismatch is also a request-smuggling precondition worth flagging
separately. **Load balancer** — inconsistent system times or differing
internal IPs/hostnames across repeated requests/error messages, or an SSRF
callback landing on a different internal IP each time; F5 BIG-IP sets a
`BIGipServer` cookie specifically. **CDN** — WHOIS the resolved IPs
(Akamai/Cloudflare/Fastly ranges are a direct tell); if in front of a CDN,
finding the origin server (via mail headers, DNS history/CT logs, IP-range
scanning, or SSRF) can let you bypass the CDN's own protections (WAF, rate
limiting, bot detection) entirely by hitting the origin directly.

**WAF detection** — throw a canary payload at a throwaway parameter and see
if it gets blocked:
```bash
curl -s "https://<TARGET>/?foo=' UNION SELECT 1" -o /dev/null -w "%{http_code}\n"
curl -s "https://<TARGET>/?foo=<script>alert(1)</script>" -o /dev/null -w "%{http_code}\n"
```
A block page's own content sometimes names the WAF product directly; WAF response cookies/headers are another tell. If the WAF is a cloud front-end (not on the origin itself), the CDN-bypass angle above also bypasses it.

**Network firewall/IDS-IPS**: a port scan returning mostly `filtered`
(no response to SYN) suggests a firewall is present; mostly `closed` (RST
responses) suggests it may not be. An automated scan that gets your source
IP blocked mid-scan indicates an active IPS.
