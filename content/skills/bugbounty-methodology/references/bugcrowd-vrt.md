# Bugcrowd Reports and the VRT

Scope: a report for a program on Bugcrowd (`deliverable.platform: bugcrowd`, template `finding-bugcrowd.md`) and the
Vulnerability Rating Taxonomy (VRT) entry and priority it carries. Field order and the other platforms are
`references/platform-reports.md`; the CVSS arithmetic is `references/cvss-mapping.md`.

## What Bugcrowd's form takes

The template follows the submission form: Title, Target, URL / location of the vulnerability, Technical severity
(one VRT entry), Description (summary, steps, impact, attachments and references, fix). The operator pastes each
field; the report holds no ledger id, no job id and no `evidence/` path. Three differences from HackerOne:

- **The severity field is a taxonomy entry, not a vector.** Pick the VRT entry that names the root cause. Add a
  CVSS 3.1 vector in the Description only when the brief says the program also wants one.
- **The Target is a name from the program's target list**, spelled as the list spells it, with the endpoint on the
  location line.
- **Triage sets the final priority.** The reporter's priority is a proposal; the program's brief and any
  program-specific VRT override (a "VRT overrides" or "rewards" table in the brief) outrank the taxonomy default.

## How the VRT is built

Source of truth: the open-source taxonomy at https://github.com/bugcrowd/vulnerability-rating-taxonomy (README:
anatomy, priority scale) and its current release at https://bugcrowd.com/vulnerability-rating-taxonomy. Entries
move between releases, so the brief's version date decides when it names one.

- An entry is `Category > Subcategory > Variant`; a variant exists only where priority differs between subcases.
- Priority runs P1 critical, P2 high, P3 medium, P4 low, P5 informational.
- **A null priority means "varies with context"**, not "none": Path Traversal, Race Condition, HTTP Request
  Smuggling, Cache Poisoning, Cache Deception, Unsafe Cross-Origin Resource Sharing, Privilege Escalation and LDAP
  Injection carry none. The proposal then rests on the evidenced impact (the ledger severity and the attacker
  position) and says so on the Rationale line.
- A subcategory with variants takes the variant that matches the evidence: *Insecure Direct Object References
  (IDOR)* is P1 to P5 by variant, and picking the subcategory alone leaves the priority open.

## Ledger class to VRT entry

Default priority is the taxonomy's; `varies` is a null priority.

| Finding class | VRT entry | Default |
|---|---|---|
| Stored XSS reaching other users | Cross-Site Scripting (XSS) > Stored > Non-Privileged User to Anyone | P2 |
| Stored XSS in an admin-only surface | Cross-Site Scripting (XSS) > Stored > Privileged User to Privilege Elevation / to No Privilege Elevation | P3 / P4 |
| Reflected XSS that fires for a victim | Cross-Site Scripting (XSS) > Reflected > Non-Self | P3 |
| Self-XSS | Cross-Site Scripting (XSS) > Reflected > Self, or Stored > Self | P5 |
| SQL injection | Server-Side Injection > SQL Injection | P1 |
| Code or command execution | Server-Side Injection > Remote Code Execution (RCE) | P1 |
| XXE | Server-Side Injection > XML External Entity Injection (XXE) | P1 |
| Local file inclusion | Server-Side Injection > File Inclusion > Local | P1 |
| Template injection | Server-Side Injection > Server-Side Template Injection (SSTI) > Basic / Custom | P4 / varies |
| SSRF reading internal secrets / data | Server Security Misconfiguration > Server-Side Request Forgery (SSRF) > Internal Secrets Exposure / Internal Data Exposure | P2 / P3 |
| SSRF reaching internal ports | ... > Internal Port Service Scan / Internal Port Scan Only | P3 / P4 |
| SSRF that only resolves a name | ... > External - DNS Query Only | P5 |
| IDOR, read and write across tenants by a guessable id | Broken Access Control (BAC) > IDOR > Modify/View Sensitive Information (Iterable Object Identifiers) | P1 |
| IDOR, write only / read only | ... > Modify Sensitive Information (Iterable...) / View Sensitive Information (Iterable...) | P2 / P3 |
| IDOR on unguessable ids (GUID, UUID) | ... > Modify/View Sensitive Information (Complex Object Identifiers GUID/UUID) | P4 |
| Vertical privilege escalation | Broken Access Control (BAC) > Privilege Escalation | varies |
| Authentication bypass | Broken Authentication and Session Management > Authentication Bypass | P1 |
| 2FA bypass | Broken Authentication and Session Management > Second Factor Authentication (2FA) Bypass | P3 |
| Session fixation | ... > Session Fixation > Remote Attack Vector / Local Attack Vector | P3 / P5 |
| OAuth account takeover | Server Security Misconfiguration > OAuth Misconfiguration > Account Takeover | P2 |
| CSRF across the application | Cross-Site Request Forgery (CSRF) > Application-Wide | P2 |
| CSRF on one action | Cross-Site Request Forgery (CSRF) > Action-Specific > Authenticated Action | varies |
| Open redirect | Unvalidated Redirects and Forwards > Open Redirect > GET-Based | P4 |
| Subdomain takeover | Server Security Misconfiguration > Misconfigured DNS > Subdomain Takeover | P3 |
| Clickjacking on a sensitive action | Server Security Misconfiguration > Clickjacking > Sensitive Click-Based Action | P4 |
| No rate limit on login / registration / SMS | Server Security Misconfiguration > No Rate Limiting on Form > Login / Registration / SMS-Triggering | P4 |
| Default credentials | Server Security Misconfiguration > Using Default Credentials | P1 |
| Exposed admin portal | Server Security Misconfiguration > Exposed Portal > Admin Portal | P1 |
| Secret exposed on a public asset / internal asset | Sensitive Data Exposure > Disclosure of Secrets > For Publicly Accessible Asset / For Internal Asset | P1 / P3 |
| Debug page with server configuration | Sensitive Data Exposure > Visible Detailed Error/Debug Page > Detailed Server Configuration | P4 |
| Password-reset poisoning through the Host header | Sensitive Data Exposure > Weak Password Reset Implementation > Token Leakage via Host Header Poisoning | P2 |
| Mail spoofing to the inbox | Server Security Misconfiguration > Mail Server Misconfiguration > Email Spoofing to Inbox due to Missing or Misconfigured DMARC on Email Domain | P4 |
| Path traversal, race condition, request smuggling, cache poisoning | Server Security Misconfiguration > Path Traversal / Race Condition / HTTP Request Smuggling / Cache Poisoning | varies |
| Padding oracle | Cryptographic Weakness > Side-Channel Attack > Padding Oracle Attack | P4 |
| Outdated component, no exploit shown | Using Components with Known Vulnerabilities > Outdated Software Version | P5 |

Classes with no VRT entry of their own (business-logic flaws, mass assignment, insecure deserialization, prototype
pollution) take the entry for the demonstrated consequence (an RCE entry for execution, Privilege Escalation for
a role change); the Rationale says the class has no entry and names the consequence entry used. Never invent an
entry name.

## Priority beside the ledger severity

| Ledger severity | Usual VRT priority |
|---|---|
| critical | P1 |
| high | P2 |
| medium | P3 |
| low | P4 |
| info | P5 |

- The Rationale line states the VRT entry's default and, in one clause, why the proposal stays or moves (an
  account or victim click moves a P1 default down only as far as the evidence supports; never to reach a payout
  band).
- A program-specific override in the brief ("every IDOR on `api.` is P2") outranks the table; quote the brief's
  wording in the Rationale.
- Where the ledger severity and the VRT default disagree (a P5 entry with a demonstrated account takeover chain),
  the report names the entry for the root cause and puts the demonstrated impact in the first paragraph of Impact;
  the reviewer reads the disagreement on the Rationale line, and the ledger severity is not rewritten.
- Ineligible classes (`references/ineligible-classes.md`) apply first: a P5 entry the program lists as out of
  scope for payment is a report only when an exception from that reference is met.

## Duplicates on Bugcrowd

The program's policy decides; the operator checks the program's disclosed activity before submitting
(`references/duplicate-avoidance.md`).

## Next steps

- The report's other fields and the CWE for a class that has no VRT entry → `references/platform-reports.md`
- A CVSS vector asked for beside the VRT → `references/cvss-mapping.md`
- A class the program does not pay for → `references/ineligible-classes.md`
