---
name: ad-methodology
description: "On-prem Active Directory: a domain controller or domain account in hand, Kerberos, credential theft, NTLM relay and poisoning, trusts, GPOs, persistence. AD CS/PKI and SCCM/MECM/MDT/WSUS/SCOM deployment abuse live in their own spines: `adcs-methodology`, `sccm-methodology`. Covers tier-0/tier-1 blast-radius awareness, the hard-to-reverse actions needing explicit client sign-off, BloodHound-collection data handling, AD severity framing (foothold→Domain Admin = Critical), and a recon-first decision tree routing to the references under `references/`. Use for ANY on-prem Active Directory engagement — scoping, deciding what to try, in what order, and what to hand back."
cwe: [CWE-269, CWE-294, CWE-347, CWE-521, CWE-522, CWE-732, CWE-1392]
---

# AD Methodology — Routing Spine & Engagement Guidance

Engagement judgment (blast radius, sign-off, severity) plus a recon-first
decision tree routing to the per-surface references under `references/`. Start
here; load a reference only when you commit to that surface. The judgment rules
below apply across all references.

## Reference Index

Read the one the decision tree (or your finding) points at, not all of them:

| Reference | Covers |
|---|---|
| `references/recon.md` | **Always first.** Network/DNS/LDAP/RPC/SMB enum, null sessions |
| `references/recon-bloodhound.md` | Any domain account: BloodHound/RustHound/CertiHound/SOAPHound collection, quick-win paths |
| `references/recon-objects.md` | One object's rights, members or links: privileged groups, GPOs, MachineAccountQuota, deleted objects, RODC, password policy; a domain-joined Linux foothold |
| `references/kerberos.md` | A bare user list, accounts with an SPN or without pre-authentication, `KRB_AP_ERR_SKEW`: AS-REP/Kerberoasting/timeroasting, user enum; a ticket in hand and a website that asks `Negotiate` |
| `references/kerberos-delegation.md` | A delegation flag on an account, or write on a computer object: unconstrained/constrained/RBCD, S4U2self, bronze bit |
| `references/kerberos-relay-pac.md` | An SPN whose host has no DNS record, a Kerberos login you can coerce, a DC behind on patches: relay, reflection (Ghost SPN), forged PAC, sAMAccountName spoofing |
| `references/credential-access.md` | A hash, ticket or captured NetNTLM in hand, read on LAPS or a managed account, a Server 2025 DC: PtH/OPtH/PtK, LAPS/gMSA/sMSA/dMSA/BadSuccessor |
| `references/credential-access-attributes.md` | SYSVOL readable, notes in `description`, a computer account never used: GPP cpassword, attribute leaks, pre-created accounts, DSRM extraction |
| `references/credential-access-ntds.md` | Replication rights or a DC's disk: NTDS.dit, DCSync, reversible encryption, bounded Zerologon check |
| `references/credential-access-dpapi-lsass.md` | Admin on a domain host, `$DCC2$` hashes, `msLAPS-EncryptedPassword`: DPAPI domain backup key, cached creds, LSASS |
| `references/credential-access-acl-spray.md` | An edge from an account you hold (`GenericAll`, `WriteAccountRestrictions`), or a recovered password to try on others: ACL/ACE abuse, password spraying |
| `references/relay-lateral-movement.md` | You need a machine to authenticate to you: coercion (PrinterBug/PetitPotam/DFSCoerce/ShadowCoerce/WSPCoerce), listener ports |
| `references/relay-poisoning.md` | LLMNR/NBT-NS/mDNS, WPAD or DHCPv6 on your segment, hosts running WebClient: name poisoning, mitm6, WebDAV coercion |
| `references/relay-ntlm.md` | A login you can forward, a mail client's (`AUTH NTLM`) among them; signing not required, or required on an unpatched target: NTLM relay (MSSQL, ADFS), LDAP actions, re-authentication |
| `references/relay-host-to-host.md` | A credential valid on another host, a writable share, PXE, Exchange, Print Spooler: DCOM, share hash-farming, PrintNightmare |
| `references/trusts.md` | A trust in recon, or an account in `Account Operators`: trust enum, inter-realm tickets, building a trust |
| `references/trusts-sid.md` | A parent, sibling or trusting domain beyond the one you own: SID History, one-way trust accounts, SID-filtering bypass |
| `references/trusts-pam-federation.md` | Cross-trust unconstrained delegation, PAM/bastion-forest abuse, Entra Connect across domains (`MSOL_*`, `AZUREADSSOACC$`), ADFS/Golden SAML |
| `references/gpo-abuse.md` | Write on a GPO, or on `gPLink` of an OU: code execution on the linked hosts, owned-GPO reversible proof |
| `references/persistence.md` | In directory objects: DCShadow, AdminSDHolder/ACE backdoors |
| `references/persistence-skeleton-sid.md` | In a DC's LSASS or `sIDHistory`: Skeleton Key, SID History injection |
| `references/persistence-tickets.md` | A `krbtgt`, service-account or KDS root key: Golden/Silver/Diamond/Sapphire tickets, Golden gMSA |
| `references/persistence-misc.md` | krbtgt RBCD, DSRM fallback credentials, GPO-based persistence, ADIDNS injection |
| `references/tooling.md` | `command not found` in `exec` or a job: exec-safe invocations, structured output, listener ports |

**Cross-family spines:** AD CS / PKI (ESC1–ESC17, Certifried, phantom templates,
relay to CA endpoints ESC8/ESC11, golden certificates, Shadow Credentials) →
`skill_load('adcs-methodology')`. SCCM/MECM/MDT/WSUS/SCOM deployment abuse
(Misconfiguration Manager mapping, NAA/site-DB/PXE extraction, app deployment,
site takeover) → `skill_load('sccm-methodology')`.

## Tier-0/Tier-1 Asset Awareness

Some compromised hosts carry blast radius for the entire domain (or every
domain that trusts it). Identify these during recon and treat any action
against them as higher-stakes:

- **Domain controllers** — anything touching DC state (restarts, reboots,
  replication, `NTDS.dit`/registry changes) risks the whole domain's
  availability.
- **PKI/CA servers** (AD CS) — a compromised CA can forge trust for the whole
  PKI (golden certificate); CA service restarts (ESC6/ESC7 flag flips) are as
  disruptive as a DC restart. Detail: `skill_load('adcs-methodology')`.
- **Entra Connect (Azure AD Connect) / PTA servers** — the on-prem/cloud identity bridge: the
  `MSOL_*` sync account holds DCSync, and the server usually reaches both directories. The domain
  half is tested here; anything against the tenant needs the tenant in scope
  (`skill_ref('cloud-azure-methodology', 'hybrid-sync-auth-paths')`).
- **Backup infrastructure** — often holds domain-wide credentials; disrupting
  it removes the client's recovery path mid-engagement.
- **Deployment/management infra** (SCCM/MECM, MDT, SCOM, WSUS) — pushes code
  to fleets on command. Detail: `skill_load('sccm-methodology')`.

Before anything beyond passive enum against a tier-0/tier-1 asset, confirm
scope and reversibility — see the sign-off list below.

## Actions Requiring Explicit Client Sign-Off

In-scope is not sufficient for these — they're hard to reverse, disruptive, or
both, and need a specific yes (not just "the engagement"):

- **krbtgt double-reset after any golden-ticket demo** — one reset doesn't
  invalidate tickets forged before the *previous* reset (two are required,
  spaced to outlast ticket lifetimes).
- **DC reboots** — an availability-critical service goes offline unplanned.
- **Any `sccm-methodology` action** (`skill_load('sccm-methodology')`) — a
  single action (malicious app deployment, patch approval, PXE/boot-media
  change) can push to every endpoint in a collection at once; "undo" means
  chasing a rollout across a fleet.
- **Any `references/persistence*.md` technique** — DCShadow, Skeleton Key, SID
  History, AdminSDHolder/ACE backdoors, forged tickets, Golden gMSA, DSRM, AD
  CS persistence: standing persistence primitives whose artifacts outlive the
  engagement unless reversed. Get time-boxed, written authorization first.

## BloodHound Collection Data Handling

Treat exported BloodHound JSON/ZIP (and any Neo4j DB from it) per the
engagement's data-handling terms: store with other evidence, never upload to
third-party services unless the terms allow, purge/return on the evidence
schedule.

## AD-Specific Severity Framing

The shared tier definitions, floor, marginal-capability caps and the AD/domain tier lines are
`skill_ref('web-methodology', 'severity')`; this paragraph is the AD delta on top of them.

- **A demonstrated path from low-privileged foothold to Domain Admin is
  Critical**, regardless of step count or generic CVSS score.
- A single ESC1/ESC8, unconstrained-delegation, or DCSync-capable ACE finding
  is Critical on its own — each is independently sufficient to reach DA.
- Findings granting only lateral movement or local privesc on one host, with
  no path further, score conventionally (Medium/High) — don't inflate
  everything AD to Critical.
- Where a full DA chain can't be safely completed within rules (e.g. the last
  hop needs sign-off not obtained), rate on demonstrated reach plus a
  documented, credible unblocked-path argument — don't silently cap severity.

## Suggested Testing Order

Start with `references/recon.md` regardless of starting position. Let what
recon surfaces drive the next step, not top-to-bottom order:

1. **`references/recon.md`** (+ `recon-bloodhound.md`, `recon-objects.md`) —
   always first. Map DCs, DNS, LDAP, BloodHound, privileged groups, GPOs,
   password policy, and whether ADCS/SCCM/MDT/SCOM/WSUS/trusts exist. With an
   account of a domain held, `references/recon-bloodhound.md` asks the graph for
   the shortest paths from it (`bloodhound_query`) to the goal's object, or to
   the privileged groups when the goal names none: one lead a path at its first
   hop, and a right on no path is data and no lead.
2. **ADCS present** → `skill_load('adcs-methodology')`: check template/CA misconfigurations.
3. **Deployment infra present** → `skill_load('sccm-methodology')`. Flag its
   blast radius before acting; high-value target or fast lateral vector.
4. **Any foothold** → `references/kerberos.md`, `references/credential-access.md`,
   `references/relay-lateral-movement.md`, in that order (quiet before noisy):
   roasting/delegation look like normal Kerberos traffic; ACL/LAPS/gMSA exposure
   before NTDS.dit/DCSync; coercion/NTLM relay is the most detectable — use it
   once quieter options are exhausted.
   Signals that open a path: a relay refused because the target requires signing (SMB, or LDAP
   on 389 whatever its channel binding) →
   `references/relay-ntlm.md` § Re-authentication; a Server 2025 DC → dMSA in
   `references/credential-access.md`; `MSOL_*` or `AZUREADSSOACC$` accounts →
   `references/trusts-pam-federation.md` (also with no trust).
5. **Trusts discovered** → `references/trusts.md` once the current
   domain/forest is compromised, to assess whether it extends across the
   boundary.
6. **`references/persistence*.md`, last, and only after domain-level
   compromise AND explicit authorization.** Post-exploitation, not discovery —
   its own scoped window, with sign-off per the list above.

| What is seen | The lead's question | Open |
|---|---|---|
| A management point in the directory | which secrets does the site give a domain account | `skill_load('sccm-methodology')` |
| A delegation flag on an account or a computer | which impersonation does it give | `references/kerberos-delegation.md` |
| An edge from an account you hold (`GenericAll`, `WriteAccountRestrictions`) | what does it let this account read or change | `references/credential-access-acl-spray.md` |
| A GPO an account you hold can write | what code execution on its linked hosts gives, within the signed boundary | `references/gpo-abuse.md` |

**Red team.** The same order, each step in its quietest form. What is seen is left for last: a
full BloodHound collection, a password spray, coercion and relay, DCSync.

**Before any domain guess.** The domain's lockout policy — its threshold and
observation window — is read from the password policy (`references/recon-objects.md`
§ Password Policy Enumeration) and answered by `lockout-policy`. Record it on the
controller too, as the fact `password-policy=lockout-threshold 5, lockout-window 30 minutes`
with the numbers read (the null session's is recorded for you): your brief's
`lockout` section, current through `row_read("lockout")`, and a `noise` gate then
show each account's refused logins seen in that window. On a client's or a
program's target the harness then counts each login before it is sent, and one that
could reach the threshold waits for a `noise` gate that names those accounts,
their realm and the window; a lab only shows the line. What others send is not
counted: each account's `badPwdCount` says how many attempts it has left
(`references/credential-access-acl-spray.md` § Recovered passwords across accounts).

**Handoff beyond the AD corpus.** Authenticated remote-exec →
`skill_ref('internal-methodology', 'file-services')` / `'remote-access'` /
`'databases-mssql'` (the other `databases-*` refs by engine); non-AD pivoting →
`skill_ref('internal-methodology', 'pivot-ligolo-chisel')`; local privesc →
`skill_ref('linux-host-methodology', 'linux-privesc')` / `skill_ref('windows-host-methodology', 'windows-privesc')`;
generic host postex on an AD foothold → `skill_load('windows-host-methodology')` / `skill_load('linux-host-methodology')`.
Pod-side tool invocations and structured output: `references/tooling.md`.
