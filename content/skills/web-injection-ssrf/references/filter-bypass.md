# SSRF — Filter & Allowlist Bypass

The bypass class depends on *what* the filter inspects: a literal-string blocklist, a domain allowlist parsed by a permissive URL parser, or a resolved-IP check performed before the fetch.

## Filter bypass for `localhost`/`127.0.0.1` blocks

```
Decimal:       2130706433
Octal:         017700000001
Shortened:     127.1
Alt loopback:  127.0.0.2   (still resolves to localhost on most systems)
IPv6 loopback: [::1]   [0:0:0:0:0:ffff:127.0.0.1]   (IPv4-mapped IPv6)
Public DNS you control, A record → 127.0.0.1
```

A blocked word in the path (`/admin`): change its case, or percent-encode one letter so that the filter still reads the
code and the internal server decodes it: `/%61dmin` in a JSON body, `/%2561dmin` in a form body or query string, which
the application decodes once before the filter. Still refused: one more `25`, for a filter that decodes before it looks.

## Filter bypass for domain-allowlist filters with a broken URL parser

```
Userinfo confusion:     https://expected-domain@attacker-domain
URL fragment:           https://attacker-domain#expected-domain
Open-redirect chaining: ?page=https://trusted-domain/redirect?to=http://internal-target
CIDR notation:          http://127.0.0.1/16
Encoded IP, per-octet:  http://0x7f.0x0.0x0.0x1/   http://0177.0.0.1/
TLD confusion:          http://attacker-domain.localhost
JAR scheme:             jar:http://attacker-domain!/
URL encoding / fuzzing combinations of the above
```
Encoded `#` in the userinfo: `http://localhost:80%2523@expected-domain/` in a form body or query string (`%23` in JSON).
It works where the validator reads `expected-domain` as the host and the fetcher decodes once more, to `#`, and goes to
`localhost`.

Open-redirect chaining works because the filter inspects only the *trusted* host; CIDR/per-octet forms and the JAR unwrap rely on the fetcher resolving more permissively than the validator parses. PHP `filter_var($url, FILTER_VALIDATE_URL)` validates *shape*, not reachability.

## An allowlisted host that serves files users upload

**Assumption:** the fetch is safe because it goes to a trusted server. An allowlist, a fixed base URL and a valid
certificate say which server answers; none says who wrote what it answers.

**Signal:** a fetch held to the application's own host, beside a feature whose content that host serves back:
attachment, upload, draft, avatar, shared document. You control the whole URL on that host, or only an id or a path
segment of it (`1/../../` as the id turns "invalid id" into a `500`: the path left its endpoint).

**Test** (each stored file is a fixture behind a `state-change` gate, `rules/core.md` §2):
1. Store a small file with a random marker and read its download URL back without your cookies. What only your session
   can read, the server's fetch may not get either: look for a tokenised or public URL.
2. Send the fetch there, by the URL or by traversal from the id. The marker comes back, or the error turns from "not
   found" into a parse error: your bytes were read as the server's answer.
3. Answer in the place of the service the fetcher expects: store a copy of that endpoint's genuine reply with one
   harmless field changed. A fetcher that adds paths of its own to a base URL needs files stored under names that make
   the download URLs end in those paths.
4. Where the reply names a next address (`content_url`), set it to your canary, then to another resource of your own on
   the same host. The second fetch has its own check, or none.

**Proof:** the application acts on a value that only your stored file holds, and stops when the file is gone.

**Not it:** an uploaded page whose image is fetched when it is rendered (`detection-vectors.md`, PDF-generator vector);
your own browser rendering the file; your file handed back to you as a download, read by nothing.

**Siblings:** a custom domain a tenant may add joins the allowlist once it is verified, sometimes minutes later: point
that domain's record at `127.0.0.1` afterwards and fetch by its name. Only with a new domain of the operator's own, in a
test tenant: adding it is a `state-change`, undone by taking it out of the tenant, and never with a domain that serves
anybody. What to reach from there: `references/schemes-escalation.md`.

## DNS rebinding — defeating validate-then-fetch

Where the filter validates a hostname's *resolved IP* at request time but a separate component fetches moments later, register a domain with a very low TTL resolving to an allowed IP on the validation lookup and to an internal IP on the fetch (or chain a CNAME through both). Confirm the target's actual re-resolution window.

Redirect-following and per-hop revalidation, the redirect-loop technique, rebinding tooling and further loopback spellings: `redirect-revalidation.md`.
