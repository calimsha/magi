---
name: web-identity
description: "Test web registration, email verification and change, invitations, SCIM provisioning and role assignment for pre-account hijacking and account enumeration. OWASP WSTG Identity Management Testing (WSTG-IDNT-01 through 05) — role definition and privilege-escalation testing (RBAC), user registration process validation (identity/domain-matching bypass), account provisioning/de-provisioning process abuse, email-address verification (token binding, email change, pre-account hijacking, address-parser discrepancies), invitation/JIT and SCIM provisioning, and account enumeration via authentication response differences (error messages, status codes, redirect URLs, page titles, timing) plus username-policy weaknesses (predictable structures, reserved-name takeover). Use when testing registration, account creation/deletion, and role assignment — distinct from testing the login mechanism itself."
cwe: [CWE-204, CWE-269, CWE-862]
---

# Web Identity — Identity Management Testing

WSTG-IDNT-05 is **Email Address Verification** and username policy is IDNT-04 in the WSTG master checklist pinned in `skill_ref('web-methodology', 'reporting-and-standards')`. Confirm scope before running anything active — account enumeration risks lockouts/IP bans if overdone, and registration/provisioning/verification tests create real accounts and change addresses: use tester accounts and mailboxes you control and register them as fixtures.

## Using the references

| Area | Reference |
|---|---|
| A role in a cookie or profile field (IDNT-01), open sign-up (IDNT-02), an invitation or an account SSO creates at first login, a leaver's access (IDNT-03), an email to verify or change, pre-account hijacking (IDNT-05) | `references/provisioning.md` |
| SCIM provisioning API: open when the product syncs users from an identity provider (SCIM URL or token in the settings, an Entra or Okta connector, a `/scim/` path, `application/scim+json`) | `references/scim.md` |
| Login, reset or sign-up answers that differ for a known name, predictable usernames (IDNT-04), Unicode look-alikes, reserved names | `references/enumeration.md` |

## Next steps

Any account/role found reachable here chains directly into `web-auth` (login mechanism itself; magic-link and reset flows: `skill_ref('web-auth', 'reset-recovery')`) and `web-authz` (once authenticated, whether the role's permissions are actually enforced server-side; SSO email trust and account linking: `skill_ref('web-authz', 'oidc')`). `web-methodology` covers the overall WSTG framework and report structure.
