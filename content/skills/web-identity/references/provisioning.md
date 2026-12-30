# Roles, Registration & Provisioning

## Role Definitions (WSTG-IDNT-01)

Objective: enumerate the application's roles (RBAC), attempt to switch into ones the tester shouldn't have, and review whether granted permissions actually match the role's stated purpose.

**Identify roles** via documentation, dev/admin guidance, source comments, or fuzzing: cookie variables (`role=admin`, `isAdmin=True`), account attributes (`Role: manager`), hidden paths (`/admin`, `/mod`, `/backups`), or well-known role/account names.

**Attempt role switching** with the vector found above. A role *parameter* isn't automatically a vulnerability (some apps sign the role claim server-side); confirm it is trusted/mutable before reporting.

**Review permission granularity** inside a role: a support engineer shouldn't reach admin functions or act on a user's behalf; no user should self-escalate outside a controlled flow; sensitive admin actions (especially affecting other accounts' security) should need a maker-checker step or MFA re-confirmation.

Tools: Burp Autorize, ZAP Access Control Testing add-on (replay requests as a lower-privileged role).

## User Registration Process (WSTG-IDNT-02)

Objective: confirm the identity requirements for self-registration match the actual security requirements of what registration grants.

Questions: can anyone register? Are registrations vetted by a human or auto-granted on criteria match? Can one identity register multiple times? Can users pick their own role at registration? What proof of identity is required, and is it verified (not just collected)?

**Identity forgery / domain-trust bypass** — if privileged roles are auto-granted based on a trusted email domain, and the registration flow doesn't verify ownership of that email (no confirmation link, or the link isn't required before privilege grant), an attacker registers with a spoofed/uncontrolled address on that domain and inherits the privilege. Also test **domain matching logic** directly:
```
Check is for: ends with "example.org"     → try: notexample.org
Check is for: contains "@example.org"     → try: @example.org.attacker.com
```
Weak substring/suffix checks like these let a non-owned domain past a naive validator.
The check and the mail may take the whole address while the database keeps only its first characters (often 255): register (a fixture) an overlong address of your own and read what is stored. Where it is cut, register `<padding>@example.org.<your-domain>`, the padding sized so that the last character kept is the last of `example.org`; confirm from your mailbox and read the stored address. Test first that your mail server accepts a name that long before the `@`: many stop at 64 characters.

## Account Provisioning Process (WSTG-IDNT-03)

Objective: confirm accounts can only be created/deleted through a properly authorized, vetted process — not just that a form exists.

Questions: which roles can provision accounts, and at what privilege level? Can any provisioner grant a level higher than their own? Can an admin or the user de-provision their own account? On de-provisioning, are the departed user's owned files/resources deleted or transferred (to whom)?

Where an identity provider provisions accounts (SCIM settings or a token page, a `/scim/` path), that API is a second write path into the user store: `skill_ref('web-identity', 'scim')`.

### De-provisioning test procedure

A "deleted" account whose data, sessions, or access survives is a finding. Test with **two disposable test accounts you created**, never a real departed user's data:

1. **Create** `testuser-a` (owner: you) and plant observable resources: an uploaded file, an API key/token, a pending invitation, a comment.
2. **Baseline authenticated access** — record what A can reach (its own profile, the file, the token's scopes).
3. **De-provision A** through the legitimate admin flow. Note what the UI *claims* happens.
4. **Immediate checks**:
   - **Re-authentication**: A's credentials must fail on every channel (password login, SSO, API key, refresh token, session cookie). A *session cookie* or *refresh token* that still works after deletion is the common gap.
   - **Re-registration**: register the same username/email immediately — if it succeeds and the new account inherits A's old resources (files, comments, group memberships, unread invitations), that is account-takeover-by-reregistration, Critical-class on privileged usernames (the reserved-username takeover variant in `references/enumeration.md`).
   - **Data residue**: A's profile page/file under its old URL — 200 with content (retention finding), 403 (access-controlled residue, better), or 410/404 (correct).
   - **Enumeration channel**: does the reset/registration flow now answer differently for the deleted username than for never-existed ones? (A "deleted but recoverable" answer is itself an oracle.)
5. **Token revocation depth** — if the app issues API keys, check the de-provisioned account's keys by *using one you created before deletion* (read-only proof call only). A working key = de-provisioning didn't revoke issued credentials.
6. **Cleanup**: this procedure creates accounts and resources on the target — every one is a state change and a fixture. Register each with `record_fixture` before you create it (what, where, how that one object is removed), and remove what the flow itself doesn't, each as registered. Account creation is `state-change` per `rules/core.md` §2 — raise the gate before step 1 on engagement types where it blocks, with the two-account plan and cleanup procedure in the request.

### Invitations and just-in-time provisioning

Invitation and SSO-driven account creation grant privilege from data the creator or provider supplies. With two tester tenants/orgs and mailboxes you control: (1) **invite token**: single-use, expiring, bound to the invited address and to the inviting tenant, revoked when the invitation is cancelled; open it signed in as a different account and after cancellation. (2) **Tampered grants**: change `role`, `tenant_id`/`org_id` or `permissions` in the accept request; the server must take them from the stored invitation. (3) **Domain auto-join and role mapping** (users from `@example.org` join automatically, or IdP groups map to roles): requires a *verified* address and claim (next section; `skill_ref('web-authz', 'oidc')` for IdP-asserted email/group claims). (4) **JIT accounts** created on first SSO login: the account must be keyed on the provider subject, not the email, and must not merge into an existing local account without proof of ownership.

## Email Address Verification (WSTG-IDNT-05)

Objective: confirm that what an email address grants (login, reset, SSO linking, tenant or role by domain, invitations) is only granted after the application has proven the user controls it, and that the proof is bound to that exact address and account. Verification is a **write path** into the account: tests here create accounts and change addresses (`state-change`, register fixtures first, `rules/core.md` §2).

**Prerequisites**: two or more tester mailboxes on different domains that you control (a local catcher such as Mailpit works), and for domain-based access a mailbox on the trusted domain or the owner's help. Never use a third party's address.

1. **Inventory email trust.** List every feature that relies on an address: login and reset, SSO linking and creation, invitations, auto-join or role by domain, allow/blocklists on the domain, approval flows sent to the address. For each, note whether the address must be verified first. Done when the list is complete for the product areas in scope.
2. **Use before verification.** Register with mailbox A and do not open the message. Record what the account can do: sign in, accept an invitation, join an organization by domain, link an SSO identity, request a reset. Then register a new account with an address that already belongs to another tester account and record whether the application allows it and what that unverified claim grants.
3. **Verification token.** (a) Request verification for address A, change the account's address to B, then open A's link: it may verify only A and only if A is still the account's address. (b) Open a link while signed in as another account or signed out: it may verify only the account it was issued for. (c) Reuse a used link; use link 1 after link 2 was issued; use after expiry. (d) Entropy and structure: not derived from the address, user ID or time; not a sequential or short numeric value. (e) Where the token leaks: the response to the request that triggered the mail, a redirect to a third-party site, analytics calls from the landing page, `Referer`. (f) Host header: a link built from `Host`/`X-Forwarded-Host` (`skill_ref('web-injection-http', 'host-header')`).
4. **Email change.** Does changing the address require the current password or re-authentication; is the new address verified before it replaces the old; does a domain rule of registration (allow or block list, role by domain) run again on the new address; is the old address notified with an undo; which address do reset and login mails go to while a change is pending; with changes A→B then A→C, does only the latest link work; run several change requests in parallel (`skill_ref('web-business-logic', 'timing-race')`) and check that a link meant for one address cannot confirm another.
5. **Pre-account hijacking** (tester A = attacker, tester B = victim with an address B controls). *Classic-federated merge*: A registers with B's address and a password; B then signs in through SSO with the same address; does the app merge and keep A's password? *Unexpired session*: A registers with B's address and stays signed in; B resets the password through the address; is A's session still valid? *Trojan identifier*: A registers with B's address and attaches a second identity (another SSO login, a phone number); after B claims the account can A still sign in? *Unexpired email change*: A starts a change to an address A controls and leaves it pending; after B claims the account does A's link still confirm? Any success lets an attacker keep access after the victim starts using the account.
6. **Parser discrepancies** (where access follows the domain). Submit variants of an address on the trusted domain and observe where the message arrives and which address the application stores and displays: quoted local part `"attacker@attacker.example"@trusted.example`, a comment `attacker@attacker.example(@trusted.example)`, an RFC 2047 encoded word whose decoded form contains `@`, routing/obsolete syntax (`@trusted.example:attacker@attacker.example`, `attacker%attacker.example@trusted.example`, bang paths), and Unicode/Punycode characters a library maps to `@` or quotes. If a message reaches your mailbox while the app shows a trusted-domain address, test what that address grants. Report the parser pair, not a long payload list.

**Composed chain** (reset, verify, link): when an unverified or attacker-pre-created account exists and SSO or reset later trusts the address, the combination of steps 2, 4 and 5 is account takeover; demonstrate it end to end only between your own tester accounts and cite each broken link.

**False positives**: an unverified account with *no* privileges and no way to use the address for access is a hygiene issue; a verification link that fetches via GET and is consumed by a mail scanner is a design weakness to note, not a bypass; "already registered" messages are an enumeration finding (`references/enumeration.md`), not a verification one.

**Completion and cleanup**: items 1-6 each have a recorded result with a control (a normal verification works once). Remove the tester accounts and revert addresses through the product, as registered fixtures. Remediation to cite: grant nothing identity-dependent until verified; bind tokens to account and exact address, single use, expiring, invalidated on change; re-authentication for email change plus notification with undo; on claiming an unverified account end its other sessions and drop pre-verification passwords, identities and pending changes; one strict address parser, reject quoted parts/comments/encoded words/source routes, and pass the parsed address to the mailer.
