# What the Backend Must Check — Integrity Tokens, App Attest, Passkeys, Mini-App Launch Data

Each of these is a signed claim the client carries to the server. The finding is what the server accepts, so every test
is a request altered in the proxy, never a forged token or a defeated provider. Use your own test accounts
(`cred-use`, `rules/core.md` §2) and replay a harmless action: a replayed payment or transfer is a state change.

## An integrity token is taken as proof of this request (Play Integrity)

- **Assumption:** the server verifies a fresh verdict bound to this exact action.
- **Signal:** a backend call carrying the token; error texts naming a verdict.
- **Where:** `StandardIntegrityManager` with `requestHash`, or `IntegrityManager` with `nonce`, in the DEX.
- **Test:** hold the request in the proxy on a test device and change a body field before the server has seen the
  token; with another fresh token, send it from a second test account; then replay a used one. Run the same action on
  a rooted emulator and on a stock device and compare the server's answers.
- **Proof:** success for a token obtained for another request, account or time; or an emulator or
  `MEETS_BASIC_INTEGRITY` result accepted for an action that claims to need device integrity.
- **Not it:** a client "integrity passed" message; a server that answers success and then drops the action. A refused
  replay does not show binding: Google clears the verdicts of a token decrypted repeatedly, so only the altered fresh
  request does. An app verdict of `PLAY_RECOGNIZED` speaks of the installed package, not of hooks injected into the
  running process.
- **Siblings:** Firebase App Check; optional verdicts enabled in the console and never read.

## App Attest is present, its checks are not

- **Assumption:** an attestation or assertion in the traffic means the server verified it.
- **Signal:** requests carrying `keyId`, `attestationObject` or `assertion`.
- **Where:** `DCAppAttestService`, `attestKey`, `generateAssertion` in the binary; the `appattest-environment`
  entitlement.
- **Test:** replay a captured assertion request unchanged; reuse an old challenge; send one test account's key and
  assertion on the other's session. With a development build signed by the client's own team, register against
  production: its `aaguid` reads `appattestdevelop`. A build re-signed by another team has another App ID and is refused
  for that, which proves nothing about the environment check.
- **Proof:** the protected response to a replayed assertion (the counter did not rise), a reused challenge, another
  user's key or a development attestation.
- **Not it:** a hook that makes the client believe it attested; the key stays in the Secure Enclave. Apple states that
  App Attest cannot prove an uncompromised OS, so a jailbroken device passing is no finding by itself.
- **Siblings:** the validation category (development, TestFlight, App Store) never inspected; an old app version's
  attestation still accepted.

## Passkeys: the signature is strong, the relying party may check nothing

- **Assumption:** passkeys are unphishable, so the server's challenge, origin and account checks hold by
  themselves.
- **Signal:** `androidx.credentials` or `webcredentials` in the association file.
- **Where:** the app's `asset_statements`; `https://<rpId>/.well-known/assetlinks.json`.
- **Test:** `curl -s https://<rpId>/.well-known/assetlinks.json` and compare `sha256_cert_fingerprints` with
  `apksigner verify --print-certs app.apk` (same bytes, printed without colons): a debug certificate or a package that
  should not be there holding `delegate_permission/common.get_login_creds` may use the site's credentials. In the proxy,
  replay your own finished login; then, each in a fresh login held before it reaches the server, alter one byte of the
  signature, and change the account identifier beside the assertion to your second test account's.
- **Proof:** a session from a replayed or altered assertion, or for the second account; the extra entry in the file.
- **Not it:** login succeeding says nothing about validation; a debug fingerprint on a staging domain.
- **Siblings:** user verification never required server-side; a sign-in page in a `WebView` whose injected script can
  ask for an assertion and relay it; an older password or OTP path beside the passkey.

## Mini-app launch data is trusted as sent (Telegram Web Apps)

- **Assumption:** `initData` from the client names the user, because the platform signed it.
- **Signal:** the first backend call carrying `initData` or `tgWebAppData` (`user`, `auth_date`,
  `query_id`, `hash`, `signature`).
- **Test:** with two test accounts, change `user.id` in one's `initData` to the other's, leave `hash` as it is, and
  send it. Then send an untouched `initData` hours old. The check the server owes:
  `secret = HMAC_SHA256(bot_token, key="WebAppData")`, `hash = hex(HMAC_SHA256(data_check_string, key=secret))`; a
  third party checks the Ed25519 `signature` with Telegram's public key instead.
- **Proof:** the second account's data, or a session from stale data where the app claims a window.
- **Not it:** an error echoed with the changed id; data read from `initDataUnsafe` that only draws the screen.
- **Siblings:** a bot token in client code or a repository signs `initData` for any user (`record_cred`, do not use it
  without `cred-use`); `start_param` and other launch parameters trusted the same way.

## Next steps

Captured flows and authorization verdicts → `skill_ref('web-authz', 'oauth')`, `skill_ref('web-api', 'recon')`.
Device and proxy setup → `references/android-dynamic-setup-frida.md`, `references/ios-dynamic.md`.
