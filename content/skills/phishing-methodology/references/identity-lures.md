# Paths That Need No Password Page — Codes, Pasted Commands, Fallbacks, Chat, Phone

Scope/ROE: these paths pass SPF/DKIM/DMARC and many defeat MFA, so a mail-only or "they have MFA" verdict misses
them. The worker reads configuration, tests with accounts and tenants the engagement owns, and reports which control
closes each path. It sends no code, lure or call to a person: that is the operator's (`SKILL.md` branches), and the
hard limits hold, so no employee exercise ends in a token, a session or a command on their machine.

## A code entered on the real sign-in page (device code)

**Assumption:** the user signs in on the provider's own domain with MFA or a passkey, so nothing was phished. In the
device authorisation grant the client that asked for the code receives the tokens, and the page cannot tell the user
who asked. **Signal:** the tenant leaves the flow allowed; CLI or TV-style clients in use. Entra, Google, GitHub and
AWS IAM Identity Center offer the grant.

**Test:** read the policy that blocks it (Entra: a Conditional Access policy on authentication flows). If it must be
proven, request a code for a test account and have the operator complete it:

```bash
curl -s -X POST https://login.microsoftonline.com/<tenant>/oauth2/v2.0/devicecode \
  -d client_id=04b07795-8ddb-461a-bbee-02f9e1bf7b46 -d 'scope=openid offline_access'
```

**Proof:** tokens reach the requester after a genuine sign-in; revoke the test session after. **Not it:** a fake
login page. **Siblings:** a page that asks the signed-in user to paste back the `localhost` redirect address, which
carries an authorisation code, then redeems it. Entra mechanics for both:
`skill_ref('cloud-azure-methodology', 'initial-access')`.

## A command the user pastes (ClickFix)

**Assumption:** users do not run commands, and what matters arrives as a link or a file. A page showing a fake
CAPTCHA or error writes a command to the clipboard and asks the user to paste it into Run, a terminal or a file
dialog's path bar: nothing is downloaded by the browser for a filter to judge.

**Signal:** page script calling `navigator.clipboard.writeText` or `execCommand('copy')` beside key instructions.
**Where:** a client site suspected of serving it; the endpoint policy. **Test:** read the page's script, never run
what it copies. For the endpoint, read whether Run and PowerShell are restricted and logged (application control,
script block logging); a proof is the operator pasting an `echo <token>` line on a test machine and the worker
finding it in the telemetry (for the Run box also the user's `RunMRU` registry key, written only when the command
started). **Proof:** a pasted command runs and whether anyone sees it. **Not it:** a fake
CAPTCHA that only collects a password. **Siblings:** lures from search ads, chat and documents.

## The weaker method still offered

**Assumption:** registering a passkey or security key made the account phishing-resistant. The provider still
accepts password plus OTP, SMS or push, and a phishing page simply offers only those; an app password skips the
second factor altogether.

**Signal:** several methods on one account; "sign in another way"; app passwords permitted.
**Test:** with a test account holding a passkey, sign in choosing another method; read whether policy requires
phishing-resistant authentication (Entra: an authentication strength in Conditional Access) and which accounts it
covers; `Get-MgUserAuthenticationMethod -UserId <user>` lists what is registered (scope
`UserAuthenticationMethod.Read.All`).
**Proof:** the account with a passkey still signs in with a phishable method. No proxy is needed or used.
**Not it:** a fallback the policy refuses at sign-in. A web application's own fallbacks and recovery:
`skill_ref('web-auth', 'passkeys-webauthn')`.

## Chat from outside, and apps that post

**Assumption:** a message in Teams or Slack comes from a colleague. External federation, shared channels and
installed apps deliver messages that no mail gateway reads; a sender posing as the helpdesk asks for a remote
support tool.

**Signal:** open external access; users accept shared-channel invites; bots with custom display names.
**Test:** read the settings (for Teams `Get-CsTenantFederationConfiguration`: `AllowFederatedUsers`,
`AllowedDomains`, `AllowTeamsConsumerInbound`, `ExternalAccessWithTrialTenants`; Slack's app approvals and who may
invite externally), and apps holding `chat:write.customize`, which lets a bot post under any name and icon. A
delivery proof goes from an owned outside tenant to a test account, under `state-change`.
**Proof:** an outsider or a bot reaches a user, with these warnings shown. A bot token keeps working after the
account that installed the app is deactivated, until the app is revoked, so it is also persistence.
**Not it:** a guest the directory already lists and labels.

## The method added after a phone call

**Assumption:** a "helpdesk" call is harmless once the password is changed. The caller talks the user into a
sign-in or a new authenticator, then registers their own method (sometimes removing the user's), and deletes the
security notices from the mailbox or hides them with a rule.

**Signal:** helpdesk resets or enrolments on a phone request; new methods allowed from anywhere.
**Test** (read-only): does registering security information require a compliant device or trusted location; how the
helpdesk proves a caller's identity; whether a new method alerts the user and the SOC. On test or incident
accounts, list methods, registered devices, `Get-InboxRule -Mailbox <user> -IncludeHidden`, deleted notices and the
audit entries for security-info registration. Calls themselves: `references/operator-run-ops.md`, work phones; a
personal phone needs its owner's consent.
**Proof:** a method can be added from an unmanaged device without anyone being told. **Not it:** a reset the
user asked for, verified by call-back.

## Result

One row per path: `path | control that closes it | state (closed / open / not tested) | evidence`. "MFA is
enforced" closes none of them by itself.
