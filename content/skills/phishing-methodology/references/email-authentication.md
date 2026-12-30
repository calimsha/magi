# Email-Authentication Assessment — SPF, DKIM, DMARC Alignment and Related Controls

Scope/ROE: branch A: DNS and header reads about in-scope domains; queries for in-scope names to public resolvers or
the client's authoritative servers are ordinary read-only traffic. Active sending (§7) is a separate gated step
(`rules/core.md` §2). Specifications: RFC 7208 (SPF),
RFC 6376 (DKIM) with RFC 8301 (algorithm and key-size updates), RFC 8463 (Ed25519), **RFC 9989 (DMARC, May 2026;
obsoletes RFC 7489 and RFC 9091)** with RFC 9990 (aggregate reporting) and RFC 9991 (failure reporting), RFC 8617 (ARC),
RFC 8601 (`Authentication-Results`), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT), RFC 7672 (DANE for SMTP), RFC 7505
(null MX).

## 1. Enumerate the domains

Every registered domain the client owns, every subdomain that sends (marketing, ticketing, SaaS senders, product
mail) and every **non-sending** domain (parked, legacy brand, typo) is a row. Sources: scope list, MX/SPF includes of
the main domain, CT names, the asset register. Row fields: `domain | role (user-mail / bulk / transactional / parked) | MX | SPF | DKIM selectors | DMARC | verdict`.

Where the harness read a domain's mail records (its run `ext-mail`), the facts `mail:spf`, `mail:dmarc` and `mail:dkim` of
the domain are the start of its row, and the records stand in the run's `mail.json`. What is left to ask is what it did not:
the names that send below the domain, the includes and their lookups (§2), selectors from received mail (§3) and the
controls of §5.

## 2. SPF (RFC 7208)

```bash
dig +short TXT example.com | grep -i 'v=spf1'
dig +short MX example.com
```

Checks: exactly one `v=spf1` record (two is a `permerror`); terminal mechanism (`-all` strict, `~all` soft-fail,
`?all` neutral, `+all` authorises everyone: critical); DNS-lookup budget: at most **10** lookups across `include`,
`a`, `mx`, `ptr`, `exists` and `redirect`, nested ones included, and at most 2 void lookups (RFC 7208 §4.6.4), else
`permerror` and SPF fails for the whole domain; `ptr` is discouraged; `ip4:`/`ip6:` ranges unnecessarily broad
(shared cloud ranges, /16s); TXT string length (255 per string; long records split into strings) and UDP size
problems. Walk includes:

```bash
for d in $(dig +short TXT example.com | grep -io 'include:[^ "]*' | cut -d: -f2); do
  echo "== $d"; dig +short TXT "$d" | grep -i 'v=spf1' || echo "NO SPF at $d"
done
```

Recurse for nested includes and count lookups (or run `checkdmarc example.com` if provisioned). Findings:

- **Dangling include**: an `include:` target that returns `NXDOMAIN` or whose domain has lapsed/changed owner can be
  registered by a third party, who then controls who may send as the client. Record the target and the evidence;
  never register it.
- Includes for vendors the client no longer uses (stale SaaS) keep their sending ranges authorised.
- A sending name that is a `CNAME` to a third party's host takes that host's `TXT` records: whoever can claim the
  target publishes its SPF.
- Non-sending domains publish `v=spf1 -all` (and a null MX, RFC 7505: `0 .`).
- SPF authenticates the **envelope** `MAIL FROM` (RFC5321.MailFrom) and `HELO`, not the visible From header; it is
  useful to DMARC only when that domain aligns with the From domain.

## 3. DKIM (RFC 6376, RFC 8301)

Selectors are not enumerable. Get them from the `s=` tag of the `DKIM-Signature` header in mail the client sent to a
seed mailbox you hold, then query:

```bash
dig +short TXT <selector>._domainkey.example.com
# a handful of conventional selectors when no header is available: default, google, selector1, selector2, k1, k2, s1, s2, mail, dkim
```

Microsoft 365 uses CNAME selectors (`selector1._domainkey` → `selector1-<domain>._domainkey.<tenant>.onmicrosoft.com`);
Google Workspace's default selector is `google`. A handful of conventional guesses is fine; a wordlist of
hundreds against the client's authoritative DNS is `noise`.

Checks on the record `v=DKIM1; k=rsa; p=<base64>`:

```bash
p=$(dig +short TXT s1._domainkey.example.com | tr -d '" ' | sed -n 's/.*p=\([^;]*\).*/\1/p')
echo "$p" | base64 -d | openssl rsa -pubin -inform DER -noout -text 2>/dev/null | head -1     # Public-Key: (2048 bit)
```

- Empty `p=` means the key is revoked.
- RSA keys under 1024 bits are not valid; 2048 is the practical target (RFC 8301). `a=rsa-sha1` signatures must not
  be produced or accepted (RFC 8301). `k=ed25519` is valid (RFC 8463) but verifier support varies.
- `t=y` marks the domain as testing DKIM: verifiers may treat failures leniently.
- On received test messages, check what the signature covers: `h=` should include `From`, `To`, `Subject`, `Date`,
  `Message-ID`; headers listed twice (oversigning) stop the addition of a second `From`/`Subject` after signing;
  a `l=` body-length tag lets text be appended to a signed body.
- **Replay**: a valid DKIM-signed message can be re-sent to other recipients without breaking the signature
  (the signature covers content, not the envelope). Report it as a design property with mitigations (oversigning,
  expiry `x=`, sender-side rate limits), not as a bypass to demonstrate.
- Third-party senders that sign with **their own** `d=` domain do not align under DMARC; they then depend on SPF
  alignment, which forwarding breaks: finding "sender stream not DKIM-aligned" with the stream named.

## 4. DMARC (RFC 9989)

```bash
dig +short TXT _dmarc.example.com
dig +short TXT _dmarc.news.example.com        # sending subdomain: no record means the receiver walks up to the organisational domain
```

Read the record against RFC 9989 section 4.7: `v=DMARC1; p=…; sp=…; np=…; adkim=…; aspf=…; rua=…; ruf=…; fo=…; t=…`.

| Element | What to judge |
|---|---|
| `p` | `none` is monitoring only: under policy, forged mail that fails DMARC is **not** requested to be quarantined or rejected. `quarantine`/`reject` are enforcement. Absent `p` is treated as `p=none` |
| `sp` | Policy for existing subdomains; a `p=reject` with `sp=none` leaves every subdomain forgeable |
| `np` | Policy for **non-existent** subdomains (RFC 9989, from RFC 9091); closes forged `anything.example.com`. Absent: `sp`, then `p` applies |
| `adkim` / `aspf` | `r` relaxed (same organisational domain) or `s` strict (exact match); default relaxed. Strict is stronger, relaxed tolerates subdomain senders |
| `rua` / `ruf` | Aggregate/failure report addresses. No `rua` means the owner has no visibility. External destinations need the receiving domain's authorisation (RFC 9990); `ruf` raises privacy considerations |
| `t` | RFC 9989: `t=y` asks receivers not to apply the `p`/`sp`/`np` policy yet (testing), and its owner expects one level below: `reject` handled as `quarantine`, `quarantine` as `none`. Reporting continues. `t=n` is the default. A receiver on RFC 7489 does not know the tag and applies the policy |
| `pct` | **Removed** by RFC 9989 (and with `rf`, `ri`). RFC 7489 receivers still honour it, so `p=reject; pct=10` is partial enforcement for those receivers. Report it as partial and note the receiver difference |
| Tree walk | RFC 9989 replaces the Public Suffix List with a DNS tree walk to find the policy domain and the organisational domain. A subdomain without its own record inherits from above; a receiver still on RFC 7489 logic may resolve differently, which strict alignment and explicit records for every sending subdomain avoid |

Alignment rule: DMARC passes only if SPF **or** DKIM passes **and** the authenticated domain (SPF's MailFrom/HELO
domain, DKIM's `d=`) aligns with the visible RFC5322.From domain in the chosen mode. A mail stream with SPF pass on
the vendor's bounce domain and DKIM signed by the vendor's own domain fails DMARC for the client's From domain.
Verify per stream on a real received message (header shape in `references/delivery-and-metrics.md` §2).

Policy context: RFC 9989 says general-purpose mail domains (user mailboxes that join mailing lists) should not use
`p=reject`, since relayed mail can fail DMARC. Do not rate `p=quarantine` on a user-mail domain as a weakness by itself;
rate `p=none` with no `rua` and no enforcement plan, `sp`/`np` gaps, and
parked domains without enforcement. Transactional/bulk subdomains and non-sending domains should be at `reject`.

## 5. Related controls

| Control | Check | Finding |
|---|---|---|
| MTA-STS (RFC 8461) | `dig +short TXT _mta-sts.example.com`; `curl -s https://mta-sts.example.com/.well-known/mta-sts.txt` | `mode: none/testing` or absent: downgrade/MITM of inbound SMTP possible; `mx:` list mismatching real MX |
| TLS-RPT (RFC 8460) | `dig +short TXT _smtp._tls.example.com` | absent: no reports of TLS failures |
| DANE (RFC 7672) | `dig +dnssec TLSA _25._tcp.<mx-host>` | requires DNSSEC; broken chain makes mail fail |
| BIMI | `dig +short TXT default._bimi.example.com` | informational; needs enforced DMARC |
| Inbound spoofing of the client's own domain in Microsoft 365 | **Direct Send**: unauthenticated mail to the tenant using the tenant's own accepted domain. `Set-OrganizationConfig -RejectDirectSend $true` (opt-in for existing tenants; GA Nov 2026) blocks anonymous mail with an accepted-domain envelope sender (P1 `MAIL FROM` only; rejection `550 5.7.68 TenantInboundAttribution`). Owner check: `Get-OrganizationConfig \| Format-List RejectDirectSend` | Setting off + no connector attribution = internal-domain spoofing path |
| Lookalike domains | `dnstwist --registered example.com` (if provisioned), or targeted `dig` on typo candidates | Registered lookalikes with MX/A records: brand-protection finding. **Record only**: no contact, no registration |

## 6. Verdicts and severity

Row per domain: `SPF verdict | DKIM verdict | DMARC policy + alignment | forgeable under policy? | notes | DNS evidence file`.
"Forgeable under policy" = no DMARC record, more than one or one that cannot be read, a policy of `none` for the name used,
`quarantine` with `t=y`, which is handled as `none`, or an SPF record that ends in `+all`, by which any sender passes; it states what the **domain owner has asked
receivers to do**, not what a gateway does. An MX changes nothing: a domain that takes no mail is forged as well as one
that does. The harness puts a domain of these cases before the client, and leaves the following to the row's notes:

- An `sp` or `np` of `none` under an enforced `p`: the names below the domain are forgeable, the domain itself is not.
- `pct` below 100: partial enforcement, for receivers on RFC 7489 alone.
- No SPF record, `?all`, `~all` or an SPF `permerror`: none gives a forged message a pass, so an enforced DMARC policy still
  refuses it, and without one the domain is forgeable for that. A `permerror` costs the client's own mail its SPF pass.
- `p=reject; t=y`: receivers are to handle a forgery as `quarantine` says, one level below. A test, and no gap by itself.

An enforced domain can still be forged where two servers disagree on a message's end
(`references/delivery-and-metrics.md` §1, SMTP smuggling).
Severity guide: user-mail or brand domain forgeable under policy — medium to high (higher with a payment, HR or
executive context from the brief); parked/non-sending domain forgeable — medium; partial enforcement — low to
medium; dangling SPF include — high (a third party can authorise itself). Baseline tiers and caps:
`skill_ref('web-methodology', 'severity')`. Remediation lines carry the exact record to publish.

## 7. Bounded active proof (optional, gated)

Policy reading is usually sufficient. A proof that a receiver accepts forged mail uses **seed mailboxes the client
controls**, a sending host named in the ROE, at most three plain-text messages per receiver, subject prefixed
`[TEST]`, no links or attachments, a header `X-Exercise-Test: <random token>`, and `From:` set to the domain under
test. Gate: `state-change` (messages created in the client's mail system) via `gate_request`, naming the seeds and the
sending host. Observe the SMTP reply (`250` accept versus a `5xx` DMARC rejection), the placement (inbox, junk,
quarantine) and the `Authentication-Results` on the delivered copy. The agent sends only if `swaks` or an SMTP client is
provisioned and port-25 egress exists; otherwise the operator sends and the agent analyses. Controls: one message from the
client's real, aligned mail path (expected delivered), one from the tester's own domain (expected per its own policy).

**Cleanup/completion**: seed messages deleted by their owner; a record of every message sent (time, from, to,
sending IP, result). Complete when every domain row has a verdict with DNS evidence, every lookalike/parked-domain
question is answered, and any active proof lists its messages and outcomes.
