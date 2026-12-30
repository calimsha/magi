---
name: web-methodology
description: "Plan web assessments, select WSTG skill families, organize fuzzing and evidence, and produce reproducible vulnerability reports. OWASP WSTG overall testing framework and reporting methodology — SDLC-integrated testing phases, related pentest methodology standards (PTES, NIST 800-115, OSSTMM, PCI DSS 11.3), report structure (executive summary, findings detail, human-factors/social-engineering checklist, reproducible test artifacts, appendices), vulnerability naming schemes (CPE/SWID/PURL), fuzzing approach and wordlist references, general testing tooling, and a full index of the web-* skill set mapped to WSTG technique IDs. Use when planning engagement scope/methodology, writing up findings, or navigating to the right web-* skill for a given test case."
cwe: []
---

# Web Methodology — Testing Framework & Reporting

This is the map, not the techniques — each technique's procedure lives in its own `web-*` skill; this file ties them together and covers planning/reporting.

## The Web Security Testing Framework (SDLC-Integrated)

Technique-level testing (the other `web-*` skills) is a **Phase 4 (Deployment)** activity inside WSTG's five-phase SDLC program; with source in hand, `code-audit-methodology` serves Phase 3. The same bug class in five places is usually a Phase 2 design gap: report one root-cause recommendation, not five findings. Phase-by-phase detail: `skill_ref('web-methodology', 'sdlc-framework')`.

## Using the references

| When | Reference |
|---|---|
| SDLC-integrated WSTG phases (before development through maintenance) | `references/sdlc-framework.md` |
| Citing a methodology standard (PTES/NIST/OSSTMM/PCI), naming affected software (CPE/SWID/PURL), or writing the report | `references/reporting-and-standards.md` |
| Working a bug-bounty program (work `bug-bounty`): its scope and rules, impact-first ranking, duplicate avoidance, platform reports, CVSS mapping | `skill_ref('bugbounty-methodology', 'platform-reports')`, and the owning skill `bugbounty-methodology` |
| The depth of the deeper look (`silent-inputs`) by what an input carries | `references/silent-inputs.md` |
| Fuzzing, or picking general web-testing tools/proxies; which request to test first, a structured value (`user:token`) in a parameter or cookie; also when fuzzed names, headers or characters leave the response identical (timing oracles) | `references/tooling-and-fuzzing.md` |
| Turning a mechanism into a demonstrated effect: proof grades (reached, accepted, effect), the control of a change and of a read, evaluator and injection proof recipes, safe code-execution proofs, cleanup by identifier | `references/effect-proofs.md` |
| Rating a finding on the ledger's five tiers, choosing between tiers, applying marginal-capability caps, or answering "is this high?" | `references/severity.md` |
| Citing a WSTG ID: the pinned WSTG revision (master checklist, commit `0664c68`) with a v4.2 crosswalk; ASVS 5.0.0 chapter anchors per skill | `references/reporting-and-standards.md` (WSTG revision pin, ASVS chapter anchors) |

## Inputs that stayed silent

The deeper look (`silent-inputs`) takes an input and a class at a time: each `state=same` line of `reactions.tsv` (`artifact_query`), where the one value sent drew no answer, beside a lead or a finding too; a `not probed` line was never tried. Which classes are plausible follows from what it carries:

| What the input carries | The question | Skill to open |
|---|---|---|
| A value a query or filter uses (search, sort, an identifier) | does a boolean or a time difference show it reaching a query | `web-injection-sqli` |
| A URL, a host name or a callback address | does the server fetch it where the answer shows nothing | `web-injection-ssrf` |
| A file name, a path or a page name | does another spelling of a path read another file | `skill_ref('web-authz', 'path-traversal')` |
| Text that is stored, logged or mailed | does it run where it is read later | `web-xss`, `web-injection-other` |
| Text a template engine or a command may hold | is it evaluated, shown by a delay or a callback | `web-injection-ssti`, `web-injection-other` |
| XML, or a body whose content type can be changed | is an entity resolved | `web-injection-xml` |
| A JSON or form object the server stores | does it take a field the client never sends | `web-injection-other` |
| A signed, encoded or serialized value | is it checked before it is trusted or deserialized | `web-session`, `web-injection-deserialization` |

## WSTG Skill Index

| Skill | WSTG category | Covers |
|---|---|---|
| `web-recon` | Information Gathering (INFO) | Search engine/OSINT, server/framework/app fingerprinting, metafile review, attack surface ID, page-content leakage, insecure source code management (exposed .git/.svn/.hg/.bzr), entry-point mapping, execution-path mapping |
| `web-config` | Configuration & Deployment (CONF) | Network/platform config, reverse proxy misconfigurations (Nginx/Caddy), sensitive file extensions, old/backup files, admin interfaces, framework debug surfaces and leaked-secret impact (Symfony/Laravel/Spring/Django/Werkzeug), framework n-day applicability triage, HTTP methods, HSTS, file permissions, subdomain takeover, cloud storage, CSP, path confusion and web cache deception, other security headers (web cache poisoning CONF-14 is in `web-injection-http`) |
| `web-identity` | Identity Management (IDNT) | Role definitions, registration process, account provisioning, account enumeration, username policy and identifier normalization, email address verification (IDNT-05), pre-account hijacking |
| `web-auth` | Authentication (ATHN) | Default creds, lockout and bounded rate-limit bypass, auth-schema bypass, remember-me, browser cache, password policy, security questions, password reset/change, magic links, alternative channels, MFA (binding/tamper/enrollment), passkeys and WebAuthn (ATHN-12) |
| `web-authz` | Authorization (ATHZ) | Path traversal/file inclusion, authz-schema bypass (incl. middleware-layer bypass), privilege escalation, IDOR, OAuth (client + authorization server), OpenID Connect relying party (ATHN-13), SAML (ATHN-11) |
| `web-session` | Session Management (SESS) | Session schema, insecure randomness (GUID/ObjectId/uniqid/mt_rand), cookie attributes, fixation, exposed session vars, CSRF, logout, timeout, session puzzling, hijacking, JWTs (claims, `jku`/`x5u`/`jwk` key headers, DPoP), concurrent sessions |
| `web-xss` | Input Validation (INPV) — XSS subset | Reflected XSS, stored/blind XSS |
| `web-injection-sqli` | Input Validation (INPV) — SQL subset | SQLi core + Oracle/MySQL/SQL Server/PostgreSQL/MS Access/NoSQL/ORM/ORM Leak/client-side SQL |
| `web-injection-other` | Input Validation (INPV) — everything else | HPP, LDAP, SSI, IMAP/SMTP, code injection, LFI/RFI, command injection (filter-bypass + exfiltration), format string, ReDoS, incubated vulns, mass assignment, CSV injection |
| `web-injection-ssti` | Input Validation (INPV) — SSTI subset | Server-side template injection (INPV-18): plaintext/code detection, engine-ID matrix, blind oracles, option-injection sub-class, per-engine RCE (Python/Ruby/PHP/Java/.NET/Node/Go) |
| `web-injection-prototype-pollution` | Input Validation (INPV) — prototype-pollution subset | Prototype pollution (no official WSTG ID): client/server detection, source vectors, filter bypasses, server-side RCE + client DOM-XSS gadgets, cross-language class pollution |
| `web-injection-http` | Input Validation (INPV) — HTTP framing/header subset | CRLF injection, HTTP response splitting, HTTP request smuggling & desync (CL.TE/TE.CL/TE.TE + CL.0/0.CL/Expect/RQP/connection-state/pause + browser-powered CSD), HTTP/2 downgrade smuggling (H2.CL/H2.TE/pseudo-header injection/tunnelling/H2C), Host header injection, web cache poisoning + entanglement |
| `web-injection-xml` | Input Validation (INPV) — XML subset | XML/XXE (incl. DoS and OOB variants, exotic file formats), XPath injection, XSLT injection |
| `web-injection-ssrf` | Input Validation (INPV) — SSRF subset | SSRF (filter-bypass catalogue, DNS rebinding, non-HTTP URL scheme exploitation, upgrade-to-XSS) |
| `web-injection-deserialization` | Input Validation (INPV) — deserialization subset | Insecure deserialization reached via a web request (Java/PHP/Python/.NET/Ruby/Node gadget chains) |
| `web-error-handling` | Error Handling (ERRH) | Improper error handling, stack traces |
| `web-crypto` | Weak Cryptography (CRYP) | TLS config, padding oracle, unencrypted sensitive data, weak crypto primitives |
| `web-business-logic` | Business Logic (BUSL) | Data validation, request forgery, integrity checks, process timing, race conditions/TOCTOU (single-packet, warm-up, multi-endpoint), usage limits, workflow circumvention, misuse defenses, denial of inventory, file upload (unexpected + malicious, IIS traversal-write chain), payment functionality |
| `web-client-side` | Client-Side (CLNT) | DOM XSS (+ self-DOM), JS/HTML/CSS injection, client-side redirect, resource manipulation, Client-Side Path Traversal (CSPT), CORS, cross-site flashing (legacy), clickjacking, WebSockets, web messaging, browser storage, XSSI, reverse tabnabbing, CSTI |
| `web-api` | API Testing (APIT) | API recon, BOLA, excessive data exposure, BFLA, mass assignment, rate limiting/resource consumption (APIT-06), inbound webhooks (APIT-09), gRPC, GraphQL; OWASP API Top 10 2023 routing |
| `web-methodology` (this skill) | Testing Framework, Reporting, Appendix | SDLC integration, pentest standards, naming schemes, report structure, fuzzing, tooling |

IDs cited by these skills follow the WSTG revision pinned in `references/reporting-and-standards.md`; v4.2 numbers differ for many items (authentication, configuration, identity), so always cite title plus ID plus revision.

Cloud/deployment-infrastructure-layer testing and mobile/firmware testing are **out of scope** for this skill set; use the mobile-methodology skill (Android/iOS, MASVS/MASTG-aligned) if the engagement scope shifts to a mobile app, the thick-client-methodology skill for installed desktop applications, or OWASP's Firmware Security Testing Methodology (see `binary-methodology`) if scope shifts to firmware.

**On-chain code** (a contract address or ABI in the bundle, `.sol`, `foundry.toml`, `Anchor.toml` or Circom in scope) → `skill_load('web3-methodology')`.

**Source review runs alongside these skills.** When source is readable (provided by the client, reconstructed from an exposed `.git` (`skill_ref('web-recon', 'metafiles-content')`), or recovered from a source map (`skill_ref('web-api', 'recon')`)), `code-audit-methodology` answers *where in the code is the bug*. A source trace is a hypothesis until a request confirms it; a suspicious response is faster to explain with the handler's source in front of you. This does **not** change the engagement type: `codeaudit` is for engagements whose *target* is a tree rather than a deployment.
