# Severity — Rating a Finding on the Ledger Scale

A finding's severity is one of `critical`, `high`, `medium`, `low` or `info`, the ledger's five tiers. This is the
shared qualitative rubric for an ordinary pentest, lab or client run, for every skill family. A family skill adds its own thresholds on top
(`ad-methodology`, `internal-methodology`, `cloud-aws-methodology`, `cloud-azure-methodology`,
`cloud-gcp-methodology`, `thick-client-methodology`, `phishing-methodology`); read that paragraph for what the family
treats specially, then come back here for the baseline.

CVSS and the bug-bounty platform mapping:
`skill_ref('bugbounty-methodology', 'cvss-mapping')`. Code-audit caps live in
`skill_ref('code-audit-methodology', 'flagged-actions-severity')`. Neither replaces this rubric. Rate after
reachability is established and the closure pass is done (`skill_ref('code-audit-methodology', 'closure-discipline')`).

## Four questions before a tier

Answer these in the finding's rationale, briefly; a rating with no answer to question 1 is a category, not a
severity.

1. **Consequence: what can now be done?** Split the answer three ways — information disclosed, state or resources
   altered, availability withheld — and say which one the finding achieves. Identify the concrete record,
   capability or operation reached, not a class label, and not the worst possible member of that class elsewhere.
2. **Context: how does that consequence matter to this organization?** Read the brief and the recon findings on
   the row to learn what the target stores, serves or controls, then rate the demonstrated
   effect against that role rather than against a fixed table for the weakness class. A share listing readable by
   Domain Users is routine in one AD estate and reveals administrative structure in another; a service account
   password is consequential according to the hosts and delegated rights it reaches. State the target-specific
   reason for the rating.
3. **Prerequisites: what must the attacker already meet?** Deduct for every condition gating the attack: required
   privilege (anonymous, an ordinary account, an administrator), another person's action, a deployment setting or
   timing window, and each step you assumed rather than demonstrated. Reach from the open internet with no prior
   foothold raises the consequence; requiring an administrator session plus a second user's action lowers it.
4. **Extent: where does the effect stop?** State whether only the attacked component is affected, or the
   consequence crosses to other accounts, hosts, tenants or datasets. Only demonstrated spread counts: a result
   behind a step you did not perform belongs to whatever completes that step, if anything, and an incomplete chain
   is rated to its last shown step.

## Below the tiers: `info`, and closing without a finding

`info` is the ledger's lowest tier and records a real observation with no demonstrated security consequence — a
hygiene weakness or context a client should fix or know, but one that leaves no party worse off. It is still a
reportable entry, distinct from a closed candidate.

Decide whether any consequence exists before choosing a tier. Where the result gives access or effect only to a
principal who could already do it — the tester's own session or record, data that account could already read, a visible
signal that harms nobody — there is no defect to rate: close the candidate with no finding (dead end or clean) and
do not report it, not even as `info`. Expected or entitled access is not a weak finding. Use `info` only for an
actual hardening observation, and `low` only when the defect has a demonstrated small consequence.

## Severity rubric: critical, high, medium, low

| Tier | Definition | Typical findings |
|---|---|---|
| **critical** | Compromise of the system's core trust or protected data that is immediate, wide-reaching and costly: someone with no privilege or only an ordinary account can seize control, or can reach the data the system exists to protect at scale. | Unauthenticated RCE; a bypass of authentication, or a credential/token trivial to forge; extracting other users' or tenants' data at scale; keys for signing, credentials for the control plane or tier-0 secrets; complete cross-tenant isolation failure; domain compromise. |
| **high** | Concrete harm to users, data or systems, behind preconditions a real attacker can reasonably satisfy, shown through an observed effect — or on a code audit through a complete static trace from attacker input to impact (capped at high, never above). | Authenticated RCE or RCE needing a common unprivileged role; privilege escalation across a real trust boundary; failures of object-level authorization that expose or alter another user's sensitive data; SQL injection reaching real data; SSRF reaching internal services, metadata or credentials; reachable sensitive credential or PII exposure. |
| **medium** | Real but contained harm: one narrow surface, or a privilege, user action or configuration barrier that is not trivial to cross, or data whose value in this deployment is limited. | Stored XSS confined to a narrow context or reflected XSS that needs a click; CSRF against an action that changes state; missing authorization on objects of lower value; disclosure that gives real help to a later step; a severe outcome held back by a confirmed, genuine barrier. |
| **low** | A confirmed weakness whose effect on this application is minor, or which costs an attacker more effort than the result is worth. | Header or cookie-flag omissions; detailed error output; self-XSS and paste-based XSS; a bare open redirect; throttling or enumeration shown with no impact; additional hardening layers whose bypass nothing reachable exercises. |
| **info** | A real defect or observation with no demonstrated security consequence: hygiene or an anchor the client should know, below `low`. | Hardening notes; configuration observations with no consequence path; a finding that matters only as context for another. |

What moves a **high** up to **critical**: internet reachability, nobody needs to authenticate or interact,
wormable or self-propagating, or impact spanning every tenant rather than one.

## Caps: marginal capability

Severity is bounded by the **marginal capability** the finding gives over the attacker's prerequisite position. If
the exploit grants no significant new control, access or capability beyond what the starting position already
holds or can get legitimately, cap or downgrade it; where the starting position is already entitled to the same
access, close the candidate with no finding. A cap lowers a rating; it never raises one. State the cap in the
rationale when it applies.

| Cap | When | Exception / note |
|---|---|---|
| **low** | No demonstrated reachable path: a dependency CVE or product version with no path from attacker input, or a sink no attacker-reachable entry point reaches. | A complete trace from a reachable entry point, or a demonstrated exploit, lifts the cap — rate the actual reach. |
| **no finding** | Equal or higher starting access: the attacker already holds the access the exploit grants (a shell as user when already user; root when already root; a trusted controller doing only what its legitimate interface already does). | Close without a finding; an actual hardening observation is **info**, not **low**. Low-to-high privilege escalation is not this: cap at **medium** for a contained local escalation. |
| **low** | Requires long-term physical possession or specialist laboratory equipment. | Temporary physical access caps at **medium**. |
| **high** | Static-only confirmation: a complete source trace with no runtime reproduction. A ceiling, not an assigned tier; rate by consequence below it. | Sanitizer/crash output or a prior recorded run is execution evidence; do not apply the cap. |
| **high** | Internal-only or non-default configuration, or a supply-chain/build position the attacker must already hold. | Not applied to a finding demonstrated from an external position; a core infrastructure component whose compromise escapes to the host or crosses tenants stays eligible for critical. |
| **high** | All XSS defaults to medium or low; cap high only for stored XSS on a critical admin page with zero-click execution. | A demonstrated chain that uses the XSS to cross a trust boundary follows its real consequence. |
| **medium** | Local vector (local privilege escalation, SUID, local file) with no VM/container escape. | Drop to low when it affects only one user's isolated data. |
| **medium** | Self-contained blast radius: impact confined to the principal's own account, tenant, project, container or device, crossing no isolation boundary. | Exception: reaches another principal, shared/multi-party infrastructure, a control plane, or an upstream position such as a CI runner or registry. |
| **no finding** | Equivalent primitives: the attacker position already has the same capability by a standard feature (an admin downloading a file the UI already serves). | Expected capability closes the finding without a report; a genuine hardening observation is **info**, not **medium**, and never critical. |
| **medium** | Needs an administrator's session first: command execution or an action an admin of a public portal reaches. | Higher when it leaves the application's boundary: the underlying node, another tenant, the domain. |
| **medium** | Reached only through a seldom-exposed component, a diagnostic or non-production setting, or a trusted operator exceeding ordinary limits. | A bypass of a named security control, or harm to physical safety, is rated up to **high**, not beyond. |
| **medium** | Requires user interaction or a precondition not trivial to obtain, with no simpler route. | Fold into the tier definitions where the interaction is the attack (CSRF, reflected XSS). |

- **Downgrade, don't delete.** A finding with a constraint is still reported, at the lower tier, with the constraint
  explained. Reachable only from inside, needing a particular role, or gated by a rare precondition: state it and
  keep the finding. Internality changes the number; it never turns a real defect into no defect.
- **Missing deployment evidence lowers confidence, not the severity floor.** Not knowing whether something faces the
  internet is not the same as knowing it is internal-only. State the gap; do not silently apply an internal-only cap.

## Usually not high or critical

Exceeding medium on any of these takes demonstrated, unusual circumstances:

- Self-XSS, or XSS where someone has to paste the payload themselves; clickjacking on an action that is not sensitive.
- Missing security headers, cookie-attribute nits or TLS configuration nits.
- An open redirect by itself, leaking no credential or token.
- Memory-safety flaws that are only theoretical, with no attacker-controlled value ever reaching them.
- A hint that something "could matter if chained with" a stack of assumptions nobody has proved.
- Anything that already requires admin, shell or physical access: the attacker already has it, so the finding adds
  little unless it crosses a further boundary.
- A session weakness whose trigger is a secret the attacker must already possess — an intercepted link, a cookie taken
  elsewhere. If the same finding does not also obtain that secret, it lands at low or medium.
- Enumeration that merely confirms an account, a domain or a version is present.
- Rate limiting or enumeration issues with no demonstrated impact.

## Acceptance checklist for high or critical

All must hold; if one does not, drop a level:

- [ ] The route to the effect is in scope and something a real engagement can reach — a laboratory-only setup, or one
      that needs an unproven earlier compromise, does not qualify.
- [ ] Someone can genuinely get into the attacker position described, and the tier accounts honestly for the
      privileges and any interaction required.
- [ ] The impact is shown rather than declared: a read or a write names the data or boundary it actually reached, and
      does not treat one record as a sample of all of them. For code audit, a complete static
      `source → control → sink → impact` trace meets this box without execution, with high as its cap.
- [ ] The closure pass turned up no real limit on exploitation, or the rationale says why the limit found does not
      apply.
- [ ] Reachability rests on evidence, not on what deployment one assumes.
- [ ] You would defend the rating in a client debrief.

## Proof grade is not severity

The proof grades (`reached`, `accepted`, `effect`) in `references/effect-proofs.md` measure how conclusively the
finding was proven. They do not set its tier, and the tier does not set the grade: a finding proven at the highest
grade may still be low. On the code-audit path, a complete static trace can be rated at high without an
observed runtime effect, and can never exceed high until runtime evidence shows more; the ceiling is not an assigned tier, so rate the
demonstrated consequence below it. Confidence is a separate field from severity: a static trace without execution
lowers confidence and names the missing runtime proof; it does not by itself assign a lower tier. A finding without
an `effect` proof keeps its severity and is reported as present, its effect not shown here (`rules/core.md` §7);
it is not inflated to compensate for the missing proof.

## Severity rubric for AD, hosts and infrastructure

- **Domain compromise is critical.** A demonstrated path from a low-privileged foothold to Domain Admin, DCSync,
  a domain-controller shell, or `krbtgt`/tier-0 credential material is critical regardless of hop count. A single
  ESC1, ESC8 or DCSync-capable ACE finding is critical **once it is demonstrated**: a certificate or ACE that is
  present and reachable but whose relay/use was not demonstrated is at most high until the last step is shown.
- **Tier-0 credential exposure is critical.** Credentials, hashes or keys of tier-0 assets or accounts (domain
  controllers, Domain/Enterprise Admins, `krbtgt`, tier-0 service accounts, domain-controller machine accounts) are
  critical when exposed to a lower-privileged principal, whether in a file, share, config, log or memory.
- **Tier-1 and host access follows what it opens.** Administrative access on a single member server is high; root
  or SYSTEM on a host is high unless the host is a domain controller, hypervisor or management plane, where it is
  critical. Lateral movement or local privilege escalation on one host with no demonstrated path further is
  medium. A credential read after a foothold is rated by what it opens, not by the read: no finding when it grants
  only access the attacker already holds (`info` only for a separate genuine hardening issue), high/critical when it
  crosses into a new tier.
- **A domain controller is a tier-0 asset.** Unauthenticated file read, authentication bypass or code execution on a
  DC is critical when it reaches credential material (hives, `ntds.dit`, LSA secrets, backup files), even when the
  single demonstrated read is a harmless file; a single non-sensitive read with no path to credentials stays high.
- **CI/CD and control-plane secrets follow what they can change.** Production signing keys, deployment credentials
  for production, registry push credentials, cloud control-plane keys and repository tokens with pipeline write are
  critical when they reach production or the whole pipeline. A scoped deploy token or repository write that leads
  to pipeline execution is high; build-log leakage of a low-value token is low to medium. A compromised CI runner or
  registry is high or critical: it sits upstream of every consumer and is in the exception list above.
- **Cloud account thresholds are in the provider skills.** `cloud-aws-methodology`, `cloud-azure-methodology` and
  `cloud-gcp-methodology` state what reaches an account-wide compromise; apply those on top of the rubric's
  marginal-capability caps.
- **Family severity paragraphs are deltas, not replacements.** `ad-methodology`, `internal-methodology`,
  `kiosk-breakout` and `email-authentication` name their own thresholds; where they differ from a generic table,
  the family threshold and its proof requirement govern, and this rubric supplies the baseline and the caps.

## Worked calibration

| Case | Tier | Why |
|---|---|---|
| Missing security header or CSP | **low** | Defense-in-depth gap with no demonstrated exploit; medium only when a demonstrated attack relies on the missing control. |
| Script from a CDN without subresource integrity | **low** | Supply-chain hygiene without a demonstrated path to change the CDN response; medium or high only if an attacker-controlled resource or MITM is shown. |
| Verbose error pages, ASP.NET `customErrors` off, `trace.axd` enabled | **low** | Information disclosure that aids recon; medium when it exposes credential or live session material. |
| Cleartext credentials in a share or config readable by a low-privileged domain account | **high to critical by what the credential opens** | The low-privileged read is demonstrated: critical if it holds tier-0 material, high for tier-1/admin, medium for ordinary-user credentials. |
| A credential in a config file read after a foothold | **whole scale; cap by delta** | No finding when it grants only access the foothold already holds (`info` only for a separate genuine hardening issue); high or critical when it opens a higher trust boundary. |
| Missing authorization on an action (vertical, data returned to the wrong role) | **high** | Crosses a real trust boundary and exposes or changes another role's data; critical for admin-level control or mass cross-user/cross-tenant data. |
| Unauthenticated file read on a domain controller | **critical** (high if a single harmless read) | Tier-0 host; unauthenticated read reaches hives or backup files and hands domain compromise; a single non-sensitive file with no credential path stays high. |
| Unauthenticated RCE | **critical** | Code runs on the target without an account; high only if it runs in a tight sandbox and nothing beyond it was reached. |
| Product version in a CVE's range but not exploited | **low** (medium with a complete traced path) | No demonstrated reachable path; the version match alone is not impact. |
| AD CS misconfiguration (ESC8) | **critical once demonstrated; high if not** | A relayed certificate for a domain-controller or privileged account and its use is critical on its own; configuration or enrollment reachability without a relayed certificate is at most high. |
| Domain compromise | **critical** | Demonstrated control of the domain trust boundary reaches every resource that trusts it. |

## Next steps

- The grades behind the proof sentence → `references/effect-proofs.md`
- Closure states, named controls and negative controls → `skill_ref('code-audit-methodology', 'closure-discipline')`
- CVSS vector and platform mapping → `skill_ref('bugbounty-methodology', 'cvss-mapping')`
- Code-audit reachability caps and version matrix → `skill_ref('code-audit-methodology', 'flagged-actions-severity')`
