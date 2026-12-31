# Passkeys & WebAuthn (WSTG-ATHN-12)

Findings are in the relying party's (RP) verification code and the paths *around* the passkey. The RP must run every step of W3C WebAuthn Level 3 §7.1 (registration) and §7.2 (authentication).

## Prerequisites

- Two tester-owned accounts (A, B) at the target, each allowed to register a passkey. Registering a credential is `state-change`: raise the gate and register both accounts as fixtures first (`rules/core.md` §2). Remove the test credentials when done.
- A **virtual authenticator** so you control the key material: Chromium DevTools → *More tools → WebAuthn → Enable virtual authenticator environment* (CTAP2, `internal` transport, resident key and user verification on), or over CDP: `WebAuthn.enable`, `WebAuthn.addVirtualAuthenticator {options:{protocol:"ctap2",transport:"internal",hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}}`, `WebAuthn.getCredentials` to export the private key for re-signing.
- An intercepting proxy to edit the JSON the page exchanges with the server. Fields in `clientDataJSON`, `authenticatorData`, `attestationObject` and `signature` are base64url (no padding); decode and re-encode with `tr '_-' '/+'` as in `skill_ref('web-session', 'tokens-hsts')`.
- `webauthn.io` is a public demo RP for comparison, not a target.

## Step 1: observe both ceremonies

Complete one registration and one login with the proxy on. Record, from the options the server sends (`navigator.credentials.create()` / `.get()` arguments): `challenge`, `rp.id`/`rpId`, `userVerification`, `attestation`, `authenticatorSelection`, `excludeCredentials`, `allowCredentials`, `user.id`, `mediation` (`conditional` means passkey autofill, which requires empty `allowCredentials`, so the server finds the account from `userHandle`). Record also what the server sends back after success (session cookie / token) so later steps have a success oracle.

Done when you hold: one full registration, one full login, and the exact request/response pair carrying each of `challenge`, `clientDataJSON`, `authenticatorData`, `signature`, `userHandle`, `credentialId`.

## Step 2: challenge handling

Run each against account A with a fresh login ceremony as control; the server must reject every one:

1. Replay the same login response after it succeeded once.
2. Submit a response signed for an older challenge, or one issued to a different session (start the ceremony in browser 1, answer it from browser 2's session).
3. Wait past the server's challenge lifetime (a few minutes; record the exact value if it accepts) and answer.
4. Strip or blank the challenge-binding on the server request (some APIs echo the challenge back; the server must use its own stored copy).

A challenge that is reusable, global, or predictable (sequential, time-derived) is the finding. Acceptance after a long delay is a weaker, report-as-hardening result unless it is cross-session.

A passkey challenge that is itself a signed token (it decodes to a JWT with `iat` and `exp`) suggests a server that keeps no copy of it, and so cannot tell a replay from the first use: run 1 and 2 well inside its lifetime, then measure where that ends, which can be minutes after `exp`.

## Step 3: origin, RP ID, ceremony type

Decode `clientDataJSON` (`{"type","challenge","origin","crossOrigin"}`) and `authenticatorData` (first 32 bytes are `rpIdHash`; byte 32 holds the UP/UV/BE/BS flags). Mutate one value per request and send it:

| Mutation | Meaning of acceptance |
|---|---|
| `type` `webauthn.get` ↔ `webauthn.create` | ceremony confusion: a registration response is accepted as a login (or the reverse) |
| `origin` changed to another origin | origin never checked |
| `rpIdHash` of another RP ID | RP ID not checked |
| `crossOrigin: true` where the page is not meant to be embedded | cross-origin framing allowed (`publickey-credentials-get` permissions policy) |

**Read the result correctly.** For *login*, the signature covers `clientDataJSON` and `authenticatorData`, so a tampered value being rejected only proves that the signature is verified, not that the origin is. To test the origin check on its own, produce a **validly signed** response for a different origin with your own virtual authenticator (export the private key from `WebAuthn.getCredentials` and re-sign, or use `python-fido2`'s client with a chosen origin), and send that: acceptance is the finding. For *registration* with `attestation: "none"` (the usual passkey setting) nothing is signed over these values, so the edits above test the RP's checks directly.

Related origins: if `https://<rp-id>/.well-known/webauthn` exists, list the `origins` it names; every one must belong to the organization, and the server must accept only those origins. A listed origin that is user-content hosting, a parked domain or a takeover candidate (`skill_ref('web-config', 'takeover-cloud')`) allows a credential ceremony on an attacker page.

## Step 4: assertion fields

- **UP/UV flags**: if the options say `userVerification: "required"`, clear the UV bit and send a (validly signed) response; acceptance means UV is not enforced.
- **Signature counter**: synced passkeys usually report `0` forever. A server that *rejects* a non-increasing counter locks out legitimate users; one that ignores a counter that *does* regress on a device-bound key misses a clone signal. Report only the observed handling.
- **Credential ID substitution**: from account B's session, send a login response whose `credentialId`/signature belong to B while the request names account A (`username`, `allowCredentials`, or a cookie). The server must sign in the credential's owner or reject, never A.
- **`userHandle` binding** (discoverable-credential login, empty `allowCredentials`): send credential of A with `userHandle` of B. The server must check that the handle equals the owner of the credential ID. Acceptance as B is an account takeover given only an own passkey.
- **BE/BS flags**: if the RP gates features on "device-bound" vs "synced", change the bits (validly signed) and see whether the policy follows the bits.
- **AAGUID policy** (only specific authenticator models allowed): with `attestation: "none"` the AAGUID is unsigned; change it in `attestationObject` and register; acceptance means the restriction is advisory only.

## Step 5: fallback and recovery (usually where the finding is)

A passkey protects the account only if every other way in is equally strong.

1. List every offered method on the login page for an account *with* a passkey: password, SMS/email code, magic link, security questions. Choose the weak one directly (`skill_ref('web-auth','bypass')` alternative channels).
2. Walk lost-passkey recovery for account A (own account). If an email link alone yields a new session or a new passkey registration, the passkey is only as strong as the mailbox; note whether the old credentials are revoked and the owner is notified.
3. Check that lockout and rate limits apply on every fallback (`skill_ref('web-auth','credentials-lockout')`, bounded procedure).
4. Check MFA/step-up is not skipped when the session was created by passkey vs password (`skill_ref('web-auth','cache-mfa')`).
5. Username-first login: does the options response differ for accounts with and without passkeys (`allowCredentials` present/absent, different credential IDs)? That is enumeration (`skill_ref('web-identity','enumeration')`).

## Step 6: credential management

- Adding a passkey must require recent authentication (password/passkey/OTP within minutes) and notify the user. From an authenticated session with no re-auth, add a second passkey to your own account; success gives a durable backdoor to anyone who briefly holds a session (XSS, cookie theft).
- List/delete credentials: replay the delete request with B's credential ID from A's session (BOLA, `skill_ref('web-api','authorization')`). Deleting your own last passkey must not silently leave a weaker-only account.
- Registration: send the same credential ID to register on a second account; send a modified `user.id`/`user.name` in the registration request (the server must use its own session's user); check `excludeCredentials` is enforced server-side (the client-side exclusion can be dropped by the proxy).
- `user.id` must be opaque random bytes, not an email, username or sequential ID.

## A passkey login response (assertion) in the Windows event log

**Assumption:** a host's diagnostics hold no credential. Windows 11 logs the response of every passkey login that passes through its WebAuthn API: Windows Hello, a security key, a phone, an authenticator plug-in. Without the security update that cuts the logged signature short, the entry is the whole response, and where the server fails 1 and 2 of Step 2 it signs in as that user from another machine.
**Signal:** a session on a Windows 11 host where people sign in with passkeys. A local member of `Users` can read this log; over the network, a member of Event Log Readers, Remote Desktop Users, Remote Management Users or Administrators (add `-ComputerName <HOST>`).
**Test** (read-only): print whose entry it is and how long its signature is. The response itself is a credential and stays unprinted; the site is the `origin` in its `clientDataJSON` (Step 3).

```powershell
$x = "*[System[EventID=2106] and EventData[Data[@Name='Name']=`"authenticationResponseJSON`n`"]]"   # the `n is in the event: without it nothing matches
Get-WinEvent -LogName Microsoft-Windows-WebAuthN/Operational -FilterXPath $x -MaxEvents 5 | Select-Object RecordId,TimeCreated,UserId,@{n='SignatureChars';e={[regex]::Match($_.Properties[1].Value,'"signature"\s*:\s*"([^"]*)"').Groups[1].Length}}
```

8 characters are a signature cut to 6 bytes; a whole one has about 95 (ES256) or 342 (RS256 with a 2048-bit key). Event Viewer's own filter cannot express the line break and shows nothing. If it is whole, sign in once on that host with a test account of yours and send that response as 1 and 2 of Step 2 say, within the challenge's lifetime of a few minutes. Another person's entry is cited by host and record number, never copied or sent.
**Proof:** two findings, each on its own: a whole signature read by an account that is not its user's (the host), and a session from your own logged response in a second browser (the server), with a fresh login as the control.
**Not it:** a cut signature. No entries: private windows, and password managers that fill the passkey into the page themselves, leave none. A refusal after the challenge has expired says nothing about replay inside its lifetime, and a counter of `0` neither proves nor excludes replay.
**Siblings:** a proxy log, HAR file or support bundle that holds `clientDataJSON` beside `signature`. A response taken before the browser has sent it passes a check for reuse, and only a challenge bound to the session refuses it: report 1 and 2 apart. Any program in the user's session can ask Windows for a response for a site it names itself, behind the ordinary passkey prompt, and a bound challenge does not stop that, since the attacker starts the login: recognise and rate it, as prompting a person is social engineering.

## Evidence and completion

Each finding states which of the three grades you reached (`skill_ref('web-methodology','effect-proofs')`): server *accepted the mutated/replayed/cross-account response* (reached → accepted), then *a session for the wrong account was issued and one authenticated read-back proves it* (effect). Include the control (unmodified response accepted, tampered signature rejected) so rejection is attributable to the right check. Done when every row of Steps 2-6 has a recorded result (rejected / accepted / not applicable with the reason), your test credentials are removed through the product, and the virtual authenticators are discarded. Do not test against accounts you do not own and do not attempt to extract or clone a real user's passkey.

## False positives

- Rejection of a tampered login response proves signature verification only (Step 3).
- Counter `0` on every login from a synced passkey is normal.
- A cross-origin `get()` that the browser itself blocks (permissions policy) is a browser result, not an RP result; test with the server API directly.
- A passkey flow that still offers password login is not a finding unless the password path is weaker than policy requires or lets an attacker pick it for a passkey-only account.
