# Before the Login: the Authentication Surface Without an Account

Objective: what an attacker with no account learns from the login, reset, registration and MFA pages, as they answer
and as they state themselves. Nothing here logs in, guesses a password, creates an account or sends a message to a
real user: each of those is another reference's test behind its gate (`rules/core.md` §2). With a test account the
engagement provides, the same questions are tested in depth by `references/credentials-lockout.md`,
`references/reset-recovery.md` and `references/cache-mfa.md`.

## Account Enumeration Through Responses (WSTG-IDNT-04)

Read-only channels first, each one request. The login and reset form probes use a fabricated identity, one
submission per form and never repeated:
- **The login form** with a username that cannot exist (random, at the target's own domain for an email field): an
  answer naming the user ("unknown user", "no such account") rather than a generic failure is an oracle by itself.
- **The reset form** with an address that cannot exist: "no account for this address" instead of "if an account
  exists, a message was sent" is the same oracle, and sends no message to anyone.
- **An availability check** on a registration or profile field (`GET /api/users/check?name=`), and per-user paths
  that answer 403 for a name that exists and 404 for one that does not.

A generic answer to a made-up name proves nothing yet. The login form's comparison needs a name known to exist, and
a failed login against it moves that account's failure counter, a state change this reference does not make. Save
the generic answer (status, length, wording, redirect, timing) as the evidence, name the comparison untested in the
hand-back. Where the engagement provides a test account it is a lead: its row runs the comparison against that
account, behind the gate it needs (`rules/core.md` §2, `references/credentials-lockout.md`). A list of login names to
try goes behind the gate `skill_ref('web-identity', 'enumeration')` names; this reference sends none.

## Lockout and Rate Limiting as the Pages State Them (WSTG-ATHN-02)

Record what the login, help and error pages state (attempts before a lockout, a CAPTCHA after failures, a delay) and
what the responses already sent carry (`Retry-After`, `X-RateLimit-*`, a CAPTCHA field appearing). A page that states
no limit is a statement to report, not a measurement: measuring the threshold needs an account you own and a `noise`
decision (`references/credentials-lockout.md`). Never send a burst against an account that may be a real person's.

## The Reset Flow (WSTG-ATHN-08, WSTG-ATHN-07)

From the reset pages alone: what identifies the account (username, email, phone, security questions, which are weak
by themselves), the channel and form of the secret as the pages describe it (a link, a code and its length), whether
the reset page loads third-party scripts that would receive a token in its URL through `Referer`, and the answer to
an address that cannot exist (above). Requesting a reset for a real person's account sends them a message: it is a
`state-change` gate, and only for an account the engagement provides (`references/reset-recovery.md`).

## MFA Offered (WSTG-ATHN-10)

From the login flow and the help or enrollment pages: whether MFA exists, which factors (SMS, TOTP, push, WebAuthn),
whether it is optional, and the other ways in a visitor can see (a mobile API, a legacy or alternate login page, an
SSO entry point) that may skip it. Whether each path enforces it is tested with an account
(`references/cache-mfa.md`).

## Registration, Policy and Identity Provider as Stated

Whether self-registration is open (a finding only where the application is meant to be closed), the password rules
the form states or enforces in the browser, and a vendor default credential the product's documentation names: a lead
for `auth`, never tried here. The identity provider the login redirects to, its OIDC discovery document
(`/.well-known/openid-configuration`) and SAML metadata are read as published, not exercised
(`skill_ref('web-authz', 'oidc')`, `skill_ref('web-authz', 'saml')`); an identity provider the scope does not name is
not contacted beyond the redirect. Submitting a registration creates an account: a `state-change` gate, the account
registered as a fixture first (`skill_ref('web-identity', 'provisioning')`).

**Completion**: each section has its answer: an oracle with both answers saved or the channels found generic, the
limits the pages state, the reset flow's shape, the MFA offered, the registration and identity provider facts; what
needs an account is named in the hand-back as untested, or handed over as a lead for `auth`.
