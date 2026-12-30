---
name: adcs-methodology
description: "AD CS / PKI: certificate templates and CA rights (ESC1–ESC17), relay to web enrollment (`/certsrv`), Shadow Credentials, Intune/NDES connectors, CA key theft. Also weak certificate mapping (Certifried), phantom template creation, RPC relay (ESC11) and golden-certificate forgery. Routing spine with CA blast-radius awareness, sign-off gates (CertSvc restarts, template/attribute rewrites), and per-topic references under `references/`."
cwe: [CWE-269, CWE-284, CWE-287, CWE-294]
---

# ADCS Methodology — Routing Spine & Engagement Guidance

AD CS / PKI is its own attack surface inside an AD engagement: a
compromised or misconfigured CA can forge trust for the whole domain. This
spine routes to the per-topic references under `references/`; the general AD
judgment rules (tier-0 awareness, sign-off list, severity framing, recon-first
order) live in `skill_load('ad-methodology')`.

## Reference Index

| Reference | Covers |
|---|---|
| `references/adcs-enumeration.md` | Presence check, CA/template enumeration (Certipy 5, Certify, NetExec `adcs`, relayed-LDAP dump), scope/ROE |
| `references/adcs-templates.md` | A template you can enroll in that takes the subject from the requester, serves any purpose or that you can write: ESC1/2/3/4/13/15 (EKUwu); write on an account's UPN or `altSecurityIdentities`: ESC9/10/14, Certifried CVE-2022-26923 |
| `references/adcs-machine-enrollee.md` | `Enrollee Supplies Subject` templates enrollable only by `Domain Computers` (full-`find` read, machine-account creation, enrolling as `<NAME>$`, gates & cleanup), or only by an Intune connector/NDES account |
| `references/adcs-ca-acl.md` | Rights on the CA, its computer object or the templates container, a published template that does not exist, a CA-wide flag: ESC5, phantom template, ESC6 `EDITF_ATTRIBUTESUBJECTALTNAME2`, ESC7, ESC16, ESC17, ESC12 YubiHSM |
| `references/adcs-relay-forgery.md` | `/certsrv` answers or the CA's RPC takes unencrypted requests: ESC8/ESC11 relay; a certificate or `.pfx` in hand: Pass-the-Certificate/UnPAC-the-Hash, crack-gated passphrase, use by EKU; golden certificates & CA key theft, persistence (DPERSIST1-3) |
| `references/adcs-shadow-credentials.md` | Write on an account's `msDS-KeyCredentialLink` (`GenericWrite`, or by LDAP relay): Shadow Credentials + PKINIT |

Entry points from AD recon: AD CS presence (`nxc ldap -M adcs`, `certipy find`,
BloodHound/CertiHound) is found in `skill_ref('ad-methodology', 'recon')` /
`skill_ref('ad-methodology', 'recon-bloodhound')`.

## Gates & Sign-Off (AD CS specific)

- **CertSvc restarts on a CA** (flipping `EDITF_ATTRIBUTESUBJECTALTNAME2` for
  ESC6, or `IF_ENFORCEENCRYPTICERTREQUEST` confirmation) — as disruptive as a
  DC restart; flag before acting, per the `ad-methodology` sign-off list.
- **Any technique that rewrites an AD attribute** (UPN, `altSecurityIdentities`,
  `dNSHostName`, template config, CA officer list, `msDS-KeyCredentialLink`) —
  plan the revert up front and `record_cleanup` it (ESC4 owned-template proof
  is the reversible pattern).
- **Creating an AD object on the target** (phantom template, or the computer
  account of the machine-enrollee ESC1 route, `references/adcs-machine-enrollee.md`)
  — `state-change` gate; register the object and its removal with `record_fixture`
  before creation, then use `record_cleanup` for that fixture's notes and resolution.
- **Golden certificate / CA private key theft** — standing persistence that
  survives password resets and krbtgt rotation; written, time-boxed
  authorization first (`ad-methodology` persistence sign-off rule).
- Cert issuance is logged and attributable (CA logs, 4886/4887/4888/4870) —
  assume every request leaves a record naming the requester.

## Suggested Testing Order

1. `references/adcs-enumeration.md` — confirm AD CS exists, map CAs/templates,
   get the `certipy find` ESC view for the account you run as.
2. Template misconfigs (`references/adcs-templates.md`, ESC1/ESC9-class) —
   check early, before noisy relay. An
   `Enrollee Supplies Subject` template enrollable only by `Domain Computers`
   is ESC1 for a machine account, and one enrollable only by an Intune connector
   or NDES account is ESC1 for whoever controls the certificate profile
   (`references/adcs-machine-enrollee.md`).
3. CA/PKI-object ACL abuse (`references/adcs-ca-acl.md`) — ESC5/6/7 when you
   hold some write/manage right over CA objects.
4. Relay to CA endpoints (`references/adcs-relay-forgery.md`) — ESC8/ESC11 need
   a coercion primitive and a booked receiver: coercion/relay mechanics and
   listener ports are `skill_ref('ad-methodology', 'relay-lateral-movement')` /
   `skill_ref('ad-methodology', 'relay-ntlm')`.
5. Shadow Credentials (`references/adcs-shadow-credentials.md`) — when you hold
   write on a target's `msDS-KeyCredentialLink` (or can relay to LDAP).
6. Golden cert / CA key theft — only with sign-off; persistence family in the
   same reference.

## Cross-Links

- General AD recon, Kerberos, credential access, relay/lateral movement,
  trusts, persistence: `skill_load('ad-methodology')` and its references.
- Coercion primitives & NTLM relay mechanics behind ESC8/ESC11:
  `skill_ref('ad-methodology', 'relay-lateral-movement')`,
  `skill_ref('ad-methodology', 'relay-ntlm')`.
- Shadow Credentials as a credential-access primitive:
  `references/adcs-shadow-credentials.md`.
- Deployment-infra abuse that chains into ADCS (ESC17→WSUS TLS-MITM, certificate
  client-auth on hardened MPs/DPs): `skill_load('sccm-methodology')`.
- Cross-forest/cross-domain CA trust: `skill_ref('ad-methodology', 'trusts')`.
- Exec-safe pod invocations (certipy, PKINITtools, PetitPotam, krbrelayx, …):
  `skill_ref('ad-methodology', 'tooling')`.
