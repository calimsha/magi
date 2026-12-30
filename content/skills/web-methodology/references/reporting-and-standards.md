# Engagement Standards, Software Naming & Report Structure

## Related Penetration Testing Methodologies

Cite in a report's methodology section:

- **PTES** — 7 phases: pre-engagement interactions, intelligence gathering, threat modeling, vulnerability analysis, exploitation, post-exploitation, reporting.
- **NIST SP 800-115** — review techniques, target identification/analysis, vulnerability validation, assessment planning/execution, post-testing activities.
- **OSSTMM** — broader than web: physical, human (social engineering), wireless, telecom, data networks, compliance mapping (ISO 27001). Relevant when scope extends beyond the web app.
- **PCI DSS Requirement 11.3** — penetration testing for cardholder-data environments: industry-accepted methodology, CDE and critical-system coverage, external and internal testing, scope-reduction validation, application- and network-layer testing. Relevant whenever `web-business-logic`'s Payment Functionality section is in play.
- **OWASP sibling guides**: MSTG for Android/iOS, Firmware Security Testing Methodology for IoT; use instead of WSTG if scope shifts to mobile or firmware.

## Vulnerability & Software Naming Schemes

Identify affected software/versions for vulnerability databases:

- **CPE** — NVD's naming scheme, used alongside CVE IDs (`cpe:/a:vendor:product:version`). Deprecated in favor of SWID but still the most widely supported.
- **SWID** (ISO/IEC 19770-2:2015) — XML-based, NIST-recommended; CPE can be derived from SWID but not vice versa.
- **PURL** — `pkg:type/namespace/name@version?qualifiers`, identifies packages by ecosystem (npm, PyPI, Maven, Docker); use for library/framework/container findings.

Choice: client/server app → CPE or SWID; container → PURL or SWID; packaged library/framework → PURL; unpackaged library/framework → SWID; OS → CPE or SWID; OS package → PURL or SWID.

## WSTG revision pin and ID crosswalk

WSTG IDs are not stable across revisions, so every ID cited in a report names its revision. **This skill set cites the WSTG master checklist at commit `0664c68` ([checklists/checklist.md](https://github.com/OWASP/wstg/blob/master/checklists/checklist.md)).** The last tagged release, v4.2 (December 2020), numbers many items differently. When a client's checklist names v4.2, translate with the table, and cite *title plus ID plus revision* (for example "WSTG-ATHN-02 Weak Lock Out Mechanism, WSTG master 0664c68").

| Area | v4.2 | Master (pinned) |
|---|---|---|
| Information gathering | INFO-08 framework fingerprint, INFO-09 application fingerprint, INFO-10 architecture | INFO-08 framework fingerprint, INFO-09 architecture (application fingerprint folded into INFO-08) |
| Configuration | CONF-04 old/backup, CONF-05 admin interfaces, CONF-06 HTTP methods, CONF-07 HSTS, CONF-08 RIA policy, CONF-09 file permissions, CONF-10 takeover, CONF-11 cloud storage | CONF-03 old/backup/unreferenced files (extensions folded in), CONF-04 admin interfaces, CONF-05 HTTP methods, CONF-06 HSTS, CONF-07 file permissions, CONF-08 subdomain takeover, CONF-09 cloud storage, CONF-10 CSP, CONF-11 path confusion, CONF-12 additional browser security controls, CONF-13 feature-flag bypass, CONF-14 web cache poisoning (RIA policy removed) |
| Identity | IDNT-05 weak username policy | IDNT-04 enumeration (username policy merged), IDNT-05 email address verification |
| Authentication | ATHN-01 encrypted channel, 02 default credentials, 03 lockout, 04 bypass, 05 remember password, 06 cache, 07 password policy, 08 security questions, 09 reset/change, 10 alternative channel | ATHN-01 default credentials, 02 lockout, 03 bypass, 04 remember password, 05 cache, 06 weak authentication methods, 07 security questions, 08 reset/change, 09 alternative channel, 10 MFA, 11 SAML, 12 passkeys and WebAuthn, 13 OpenID Connect relying party (encrypted channel: CRYP-03) |
| Authorization, session, error handling, crypto | ATHZ-01 to 04, SESS-01 to 09, ERRH-01/02, CRYP-01 to 04 | ATHZ-01 to 05 (OAuth added), SESS-01 to 11 (JWT, concurrent sessions), ERRH-01, CRYP-01 to 04 |
| Business logic | BUSL-01 to 09 | BUSL-01 to 11 (BUSL-08/09 uploads, BUSL-10 payment, BUSL-11 denial of inventory) |
| API | APIT-99 (GraphQL) only | APIT-01 to 07, 09, 10 (gRPC), 99 (GraphQL) |

IDs in the individual `web-*` skills follow the pinned master. Where a reference file describes a v4.2 item that master merged (for example CONF-03/04), its heading says so.

## ASVS chapter anchors per skill (ASVS 5.0.0)

When an engagement asks for ASVS mapping, start from these chapters, then cite the specific requirement the evidence shows is unmet (`v5.0.0-<chapter>.<section>.<requirement>`, [OWASP/ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/master/5.0/en)). This is a routing aid, not a coverage claim.

| Skill | ASVS 5.0.0 chapters |
|---|---|
| `web-recon`, `web-config` | V13 Configuration, V3 Web Frontend Security (headers, CSP), V12 Secure Communication |
| `web-auth`, `web-identity` | V6 Authentication (including passkeys/WebAuthn and MFA), V14 Data Protection (credential storage) |
| `web-session` | V7 Session Management, V9 Self-contained Tokens (JWT), V3 Web Frontend Security (CSRF, cookies) |
| `web-authz` | V8 Authorization, V10 OAuth and OIDC, V9 Self-contained Tokens (SAML assertion handling falls under V6/V10 as the requirement text applies) |
| `web-api` | V4 API and Web Service, V8 Authorization, V2 Validation and Business Logic |
| `web-business-logic` | V2 Validation and Business Logic, V5 File Handling |
| `web-crypto` | V11 Cryptography, V12 Secure Communication |
| `web-error-handling` | V16 Security Logging and Error Handling |

ASVS 4.0.3 numbering (V2 authentication, V3 session, V4 access control, V13 API, V14 configuration) differs and must not be mixed into the same report.

## Conditional ASVS / CWE mapping

WSTG test IDs stay the default reference. Add other mappings only when the engagement asks for them:
- **ASVS** (latest stable release is 5.0.0; confirm the version the client names): cite each finding with the version tag, `v5.0.0-<chapter>.<section>.<requirement>`, naming the requirement the finding actually shows is not met. Requested verification level (L1-L3) comes from the engagement, never assumed.
- **CWE**: the weakness the root cause demonstrates, one primary ID per finding; do not stack IDs to look thorough.
- **Untested stays untested**: requirements you did not exercise are listed as not tested, not as passed. No coverage percentage, compliance or "ASVS Level N" claim unless every requirement for that level was tested and recorded, and the engagement defines that claim. No full control matrix.

## Report Structure

Structure (consultancy-style; scale down for internal reports; a bug-bounty report is one self-contained submission per finding: `skill_ref('bugbounty-methodology', 'platform-reports')`):

**1. Introduction** — version control table (version/description/date/
author), table of contents, team credentials, scope (agreed boundaries),
limitations (out-of-bounds areas, broken functionality encountered, lack
of cooperation/time/access — document these explicitly), timeline, and a
point-in-time disclaimer (have legal review the actual wording used).

**2. Executive Summary** — the elevator pitch: test objective and
business need behind it, key findings framed in business terms
(compliance exposure, reputational risk — no technical jargon here),
strategic (not line-item-technical) recommendations. Every chart/graph
included should make the message *clearer* than prose would, not just
decorate.

**3. Findings** — split logically if useful (e.g. "External Access" vs
"Internal Access" sections). For a re-test, include a subsection
summarizing prior findings' updated status with cross-references to the
current pass.
- **3.1 Findings Summary** — a scannable table: Ref ID / Title / Risk
  Level.
- **3.2 Findings Detail**, per finding: reference ID (for
  cross-referencing in later communication), title, likelihood/
  exploitability (ease of exploitation, whether working exploit code
  exists, access level required, plausible attacker motivation), impact,
  risk rating (define your Informational/Low/Medium/High/Critical scale
  explicitly in an appendix so the reader can see how it was derived;
  add a CVSS score only if the engagement requires it or it clearly adds
  value rather than just complexity), a detailed description sufficient
  to actually reproduce it (mask genuinely sensitive captured data —
  passwords, PII, card numbers — even though the technique itself should
  be fully described), and concrete remediation steps.

**Human factors** — a pass distinct from technical findings: UI text or error messages that leak enumeration-useful info; recovery flows (password reset, backup codes, SMS fallback) open to abuse; weak 2FA fallback or a UX that nudges users to disable it; support/helpdesk or shared-account processes an attacker could pose through; long-lived sessions and "remember me". Recommend technical controls first (rate limiting, lockout, hardened recovery, minimal-detail errors), then process fixes (support verification) and user guidance.

**Reproducible test artifacts** — include directly so engineers can self-verify a fix: `curl` commands, PoC HTML (e.g. a CSRF auto-submit form), HAR files, or simple automation scripts (Selenium/Puppeteer) for anything multi-step.

**Appendices**: methodology used (cite this skill set / WSTG technique IDs by category), severity/risk-rating scale definitions, cleaned tool output (never a raw dump — curate it), and a full test-case checklist (WSTG publishes an official checklist at github.com/OWASP/wstg/tree/master/checklists — attach or reference it to show coverage, including what was explicitly out of scope).

**Universal practice**: encrypt the report file.

A repair suggested for a code finding is checked against the gates in `skill_ref('code-audit-methodology', 'poc-bar-sweep-recording')` ("Fix verification") before it is written as fact; if a gate could not be cleared, the report says which one and gives the remediation in prose.

## Reporting honesty

Apply these rules to client, lab and internal reports; a bug bounty report also follows
`skill_ref('bugbounty-methodology', 'platform-reports')`.

- **Keep every claim inside what you observed.** A response naming an internal path proves the disclosure of that
  path, not that the file can be read; write the fact the response shows, not a stronger claim built on top of it.
  An impact belongs to the finding whose evidence established it, never to a neighbouring finding or to a starting
  credential the tester held rather than obtained.
- **Resolve uncertainty before writing.** If a conclusion rests on an untested assumption, either test it or record
  the fact you actually have rather than presenting the possibility as the result. Where a finding carries no
  `effect` proof, keep its severity, report it as present, its effect not shown here, and state what was shown
  and what was not (`rules/core.md` §7).
- **The title may not outrun the evidence.** A finding's title states weakness, asset and impact in one line
  (`skill_ref('bugbounty-methodology', 'platform-reports')`); read it against the evidence and narrow it until the
  evidence supports every part. Do not lead with a worst-case impact the run did not reach.
- **One defect, one finding.** A flaw reachable from many endpoints is reported once, its endpoints listed. A
  second write-up of a flaw already on the ledger is merged into the first, which keeps every site either names.
- **Name what you measured.** A report names the targets and checks the run covered; a standard or compliance
  label is never a stand-in for testing the run did not do.
- **Plain wording.** Explain the issue and its reality; avoid alarming wording and filler. The reader should see
  which finding to fix first.
