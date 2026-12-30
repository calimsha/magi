
# Code Audit Framework Secrets — What Each Signs, the Local Proof, and a Key You Found

Scope/ROE and severity caveats: see `code-audit-methodology`.

The routing rule, the hand-off block and the classic ASP COM boundary are
`references/source-to-live-routing.md`. Whether a secret found in source is also true of a running system is the
routing rule's question. The proofs here sign with a test key of your own, never the one found.

## Scope

- Framework secrets: what each signs or encrypts, what holding it allows, the local proof, the live skill
- A key you found: placeholder or real, and the credential rule

## 1. Framework secrets

A framework secret is a **forge capability**: whoever holds it makes the application accept values it never
issued. The audit has four questions: where is it defined, what does it sign or encrypt, what is the forge
worth, and is the one in the tree the one in production?

| Framework | Secret and where | It signs or encrypts | Holding it allows | Local proof (your instance, a test key you set) | Live class |
|---|---|---|---|---|---|
| Laravel | `APP_KEY` (`.env`, `config/app.php`) | encrypted cookies, `encrypt()` payloads, signed URLs (HMAC) | `decrypt()` of caller data is `unserialize` (object injection to RCE with a gadget in `composer.lock`; CVE-2018-15133 was the `X-XSRF-TOKEN` instance); forged signed URLs | `php artisan tinker`: `encrypt($value)` under the test key, send it where the code calls `decrypt()` | `web-injection-deserialization` (PHP) |
| Django | `SECRET_KEY` (and `SECRET_KEY_FALLBACKS`) | sessions on the signed-cookie backend and the default session auth hash, messages in `CookieStorage`, password-reset tokens, every `signing` use | mint session/reset/signed values; with a pickle serializer (pre-5.0) RCE | `python manage.py shell -c "from django.core import signing; print(signing.dumps({'user_id': 2}, salt='<the salt the code uses>'))"` | `web-session` |
| Flask | `SECRET_KEY` / `app.secret_key` | the entire client-side session (itsdangerous) | forge any session dict (`user_id`, `is_admin`) | `SecureCookieSessionInterface().get_signing_serializer(app).dumps({'user_id': 2})` in the project's venv, `app.secret_key` set to the test key | `web-session` |
| Rails | `secret_key_base` (`credentials.yml.enc` + `master.key`, `SECRET_KEY_BASE`) | signed and encrypted cookies, Active Storage signed ids, `MessageVerifier`/`generates_token_for` tokens | forge cookies and tokens; with a serializer that reads Marshal (cookies or other messages: `skill_ref('code-audit-languages', 'lang-ruby')`, sink catalogue), deserialization RCE | `Rails.application.message_verifier(...)` or the cookie jar through `rails runner` on the local instance | `web-injection-deserialization` (Ruby), `web-session` |
| Symfony | `APP_SECRET` / `framework.secret` | `UriSigner` for `/_fragment` (when `framework.fragments` is enabled), login links, other signed URIs | mint `_hash`-signed fragment URIs for controller references of your choice: the impact is whatever the reachable controllers do with attacker-chosen arguments (enumerate them locally before rating) | `UriSigner` from the project's container (`bin/console` with a test secret) | `web-config`, `web-injection-other` |
| ASP.NET Framework | `<machineKey validationKey decryptionKey>` in `web.config` | ViewState, forms-auth tickets, anti-forgery and role cookies | forge ViewState: remote code execution through deserialization when the key is known; forge forms-auth tickets | a local IIS/`dotnet` test host with a test key you set | `web-injection-deserialization` (.NET, ViewState) |
| ASP.NET Core | Data Protection key ring (file, Redis, blob) | auth cookies, antiforgery tokens, every `IDataProtector` payload | forge auth cookies and protected payloads; a key ring committed to the repo or shared across environments is the finding | `IDataProtectionProvider` over the leaked ring in a scratch console app | `web-session` |
| Express | `express-session` `secret` | the **session id** cookie only (contents stay server-side) | sign a session id you already hold: low impact unless the store or ids are weak | `cookie-signature` over a known sid | `web-session` |
| Express | `cookie-session` keys; `jsonwebtoken` HS secret | the whole cookie payload; any JWT | forge any session/claims | `cookie-session` with the test key; `references/crypto-token-validation.md` section 8 | `web-session` |
| Auth.js / NextAuth | `AUTH_SECRET` / `NEXTAUTH_SECRET` | the encrypted session token | forge a session | the library's own `encode()` in a scratch script | `web-session` |

Rate from the middle columns: a signing-only secret guarding a session id (Express) does not forge identity;
a secret signing a payload the server deserializes or trusts for identity does.

**Is it the production key?** Before writing "the key in the tree forges production":

- **Placeholder or real.** A blank, `changeme`, `secret`, `base64:` copied from a tutorial, a `.env.example`
  value, a value the application refuses to boot with, versus a high-entropy value in a committed `.env`,
  `credentials.yml.enc` with its `master.key`, a Helm values file. A placeholder is a *default-secret*
  finding (the deployment may never have changed it); a real one is a leak.
- **Where it differs.** Compare across `.env`, `.env.production`, compose and Helm files, CI variables as
  written in the repo, and the git history (`references/secrets-history.md`: a key rotated after it was
  committed is a *historical* secret; say whether the rotation is visible).
- **Reuse.** One key shared by staging and production, by all tenants, or by every install of a product
  (a vendor default shipped in the image) makes the exposure fleet-wide, the severity multiplier:
  fingerprint (`references/source-to-live-routing.md`, section 1) before any claim of reach.

**Local proof pattern.** Never use the key you found. Set a **test key you generate** on your own local
instance, mint the forged artifact with the framework's own library (examples in the table), and show the
application accepts it; an artifact minted under a *different* key being rejected is the negative control.
That proves the mechanism *conditional on the key*; the finding is then the key's exposure path (a repo
file, a debug page, an SSRF to metadata, a backup) and the capability's impact.

## 2. A key you found

A live-looking secret in source is a credential you did not want: stop at recording it (file, line, commit,
type, how you judged it real) and follow `references/secrets-history.md` ("A credential you did not want") —
no verification against any service, no use to forge anything on a live host, redaction in your notes. If the
brief authorizes validating the credential class on a named in-scope service, that is the live skill's action
under its gates, with the hand-off block of `references/source-to-live-routing.md`, section 1. In the report, the finding is "secret exposed in the tree" plus
the capability from the table.

## 3. Calibration and completion

- **Calibration.** Seed a scratch `.env`/`settings.py` with a placeholder, a high-entropy value and a
  `.env.example` default, and confirm the sweep from `references/secrets-history.md` plus your
  placeholder-versus-real rule classifies each correctly.
- **Caller-side evidence.** The secret's definition and every use (`path:line`: the verifier or decrypt call,
  the entry point that reaches it).
- **Impact.** Name the capability (forge identity, forge a signed object, deserialize to code) with its
  precondition (the key's exposure path), and the reach (one install, a fleet).
- **Completion.** Every framework secret in the tree has a table row and a placeholder/real verdict; every claim
  that might apply to a live system has a hand-off block (`references/source-to-live-routing.md`) with
  `scope needed` filled, or is marked as source-only.

## Next steps

- The credential rule and history mining → `references/secrets-history.md`
- Token and signature verification the secret feeds → `references/crypto-token-validation.md`
- Per-framework configuration → `references/framework-checks.md`, `references/framework-checks-rails-aspnet-node.md`; session cookies → `references/session-csrf-review.md`
- Live classes → `web-session`, `web-injection-deserialization`, `web-config`, `web-authz`
