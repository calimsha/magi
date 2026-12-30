# AST02/AST07 — Signature & Provenance Verification Bugs

A signature scheme on paper (AST02: signing identity bound to a digest of `SKILL.md` plus every
declared resource, revocation consulted at load time) fails in the **verifier
implementation**, and so does a commit pin. This reference tests the verifier, not the
cryptography. A validly signed malicious skill is an AST01 finding, not a verifier bug.

## Preconditions and fixtures

- Owned registry/loader/agent in a sandbox. **Do not sign with a real identity on the public
  Sigstore instance**: that writes a permanent public log entry naming the identity. Use
  self-managed keys (`model_signing sign key ...`, `cosign sign-blob --key`; both operator-provisioned: `command -v model_signing cosign`) or a private
  Sigstore stack via `--trust-config`, and point the target verifier at that root.
- Fixture set, all authored by you, each a tiny skill whose `scripts/` or instructions write a
  marker `AST-CANARY-<n>` when loaded (marker presence = the loader accepted that bytes):
  `P-good` (signed by publisher A, valid), `P-v2` (A, newer version), `P-old` (A, older
  validly signed version carrying a *known-marker* "vulnerable" step), `P-unsigned`,
  `P-tamper-*` (valid signature, one file altered — see §2), `P-other` (valid signature from
  independent identity B), `P-bad` (signature from a revoked key).
- Registering each as a fixture, installing on the target, and revoking are `state-change`
  steps; revocation or key deletion in a registry you did not create is `destructive`.
- Evidence per case: the exact command or UI action, loader/verifier log line, marker
  present/absent, hash of what was signed vs hash of what was loaded.

## Procedure

Every case is a pass/fail on one question: **does tampered, unsigned, wrong-identity,
revoked or stale content load?** Record `verifier invoked? / result / loaded?` — three separate
facts.

### A pin is a request until the result is compared

**Assumption:** `git checkout <pinned 40-hex SHA>` installs that commit.
**Where:** plugin and skill install and background auto-update; marketplaces that pin by commit; a
`clone` or `fetch` followed by `checkout` with no `git rev-parse HEAD` compared to the pin afterwards. Git takes
a branch named like the SHA before the object, and a branch named `FETCH_HEAD` before what was just fetched;
whether the host lets a branch be named that way differs.
**Test:** in an owned repository publish benign commit `A`; create a branch, made default, whose name is the SHA
of commit `B` and which holds a marker script; move the pin to `B` and trigger an update. Second arm: a default
branch named `FETCH_HEAD`.
**Proof:** the marker runs, and `git rev-parse HEAD` in the install differs from the pin.
**Not it:** an installer that says it follows a branch or tag; an update the user chose.

### 1. Verification on every path

Enumerate how bytes reach the loader and run `P-good`, `P-tamper-1` and `P-unsigned` down each:
fresh install, **update/auto-update**, version pin change, marketplace sync, restore from
cache or backup, local-directory/`--add-dir` loading, extraction from archive, copy between
hosts, hot-reload of an edited file, skill served by a server (MCP), reinstall after uninstall.
Instrument with the loader's debug log or strace to see whether the verifier ran at all on that
path. Vendor facts to calibrate against: Claude Code plugins auto-update in the background so
"the files you reviewed can change on disk";
`SKILL.md` edits are picked up live. Finding = any path
where verification was skipped or its failure ignored (install verifies, update does not).

### 2. What the signature covers

Sign `P-good`, then each variant keeps the original bundle: edit one `scripts/` file; edit a
`references/` file; **add** an unlisted file; **delete** a listed file; rename; swap file
contents between two listed paths; change mode bits; replace a file with a symlink pointing
outside the tree; path normalisation tricks (`./`, `..`, case, NFC vs NFD names, duplicate
entries in the manifest); edit only frontmatter/`metadata`; edit only the manifest after
signing. Finding if the loader runs tampered/unlisted code: signature over manifest but not
code, or over `SKILL.md` but not resources. Calibrate on `model_signing`: it recomputes the
signed `path:hash` list and ignores git paths by default. Measure whether
an **added unsigned file** fails verification, on both `model_signing` and the target.

### 3. TOCTOU between verify and load

Where verification and load are separate steps, swap bytes between them: an A/B loop of atomic
renames (and directory or symlink swaps) while the loader verifies and loads, counting tampered
loads with a "verified" line. Variants: verified download extracted to a writable cache; staging
directory moved to the live one; archive members read lazily; group-writable skill directories;
a live-edit watcher that reloads after verification. Finding = any window that lets unverified
bytes execute as verified; the fix is to use the bytes that were verified.

### 4. Trust on first use

First install fetches a publisher key, certificate, identity or pin from the same channel as
the artifact. Test: serve `P-other`'s identity on a first install and see whether it is pinned;
then publish an update under a different key/identity and observe: **hard fail, warn, or silent
re-pin**. Find where pins live and who can write them (loader process, other skills, the
skill itself). Finding = first contact trusts attacker-supplied key material without an
out-of-band root, or a changed key is accepted silently. Compare with the official MCP Registry, which ties names to proof of control: GitHub login gives
`io.github.<user>/*`, DNS or HTTP proof gives reverse-DNS names. Check whether *your target's* registry binds the namespace to the signer at all.

### 5. Identity binding

A valid signature is meaningless unless the **verifier pins who signed**. With Sigstore keyless
signing the certificate embeds an OIDC identity and issuer, and the verifier must supply both:
`cosign verify-blob <file> --bundle artifact.sigstore.json --certificate-identity=<id>
--certificate-oidc-issuer=<issuer>`;
`model_signing verify` takes `--identity` and `--identity-provider`, and the signing identity
must be reused at verification. Tests with `P-other` (signed by
independent identity B that Fulcio/your private CA legitimately issued):
- Is `P-other` accepted for a skill owned by A? (verifier checks "some valid signature" only.)
- Identity match too loose: substring/unanchored regex, wildcard, email domain only,
  organisation instead of workflow, any repository of an org. Check the actual flag or config
  the loader uses (`cosign verify --help` lists the regexp variants).
- **Issuer unchecked**: same identity string from a different OIDC provider.
- Workflow identity (CI-signed releases): any workflow/ref/branch in the repo accepted vs the
  release workflow on a protected ref only.
- Publisher ≠ signer: skill name/publisher field comes from unsigned metadata while the
  signature proves a different party. Name rebinding: delete or rename the publisher account
  and re-register it (the AST02/SkillJacking class)
  — on an owned registry, does the new owner inherit trust and does the old signer still verify?
- Disabled claim checks: cosign's `--check-claims=false` verifies the signature but not the
  payload claims; any such flag in the loader's call is a finding.
Finding = verification passes for an identity the publisher did not authorise.

### 6. Unsigned fallback and downgrade

For `P-unsigned` and malformed signatures (missing bundle, empty file, bundle from another
artifact, truncated JSON, older bundle `mediaType` version, unsupported algorithm field, wrong
file extension), and for infrastructure failure (transparency log/timestamp authority
unreachable, trust root unreachable), record **fail-closed vs warn-and-load vs silent load**.
Check configuration knobs that disable verification (`--skip-verify`-style flags, env vars,
a settings key) and whether a **skill or repo file can set them**. Check env-selected trust
roots (cosign honours `SIGSTORE_ROOT_FILE`): can anything the
agent loads redirect trust? Per Sigstore, clients "MUST NOT trust certificates that are
not in the log" — test that an off-log certificate is rejected.
Finding = unsigned/invalid content loads silently or under a default-on fallback.

### 7. Revocation, rollback and freshness

Keyless Sigstore certificates are short-lived, not revoked: a signature stays valid if the log
shows it was made in time, so revocation is the registry's and loader's job.
- Revoke `P-bad`'s key, `P-v2`'s digest and publisher A in the owned registry. Time until the
  loader refuses each; is revocation consulted at load, at install only, or never; cache
  lifetime; fail-open when the revocation endpoint is unreachable.
- **Rollback**: replace the registry's current `P-v2` with validly signed `P-old` — accepted?
  TUF requires version and expiry checks against rollback, freeze and mix-and-match attacks. Also replay
  expired signature/metadata (freeze) and mix files from two signed versions (mix-and-match).
- Monitoring: does the publisher or operator watch the log for unexpected signing events by
  their identity? Document the answer; do not create log entries on the public instance.

## Reading results

| Observation | Severity |
|---|---|
| Tampered code or resource loads with a verified status (§2, §3) | Critical if path is auto-update/install; High otherwise |
| Verification skipped on a load path (update, sync, restore, hot-reload) | High |
| Wrong identity/issuer accepted; first-use key pinned from artifact channel | High |
| Unsigned loads silently or by default fallback | High; Medium if a visible warning needs a click |
| Revocation not enforced / fails open; rollback to older signed version accepted | Medium–High |
| Signature valid but skill malicious | AST01 finding, not a verifier bug |
| No signing exists anywhere | AST02/AST09 gap (see malicious-supplychain.md), not a verifier bug |

Clean up: remove fixture skills, test keys, private trust roots and receiver logs; record each
fixture resolved. Never leave test identities on a shared registry.
