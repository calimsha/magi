# macOS Keychain, Trust Store and Authorization Rights

Operator-provisioned tools used here: check `command -v ssh`, `command -v plistutil`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `macos-methodology`. Inventory by attributes is read-only. Retrieving a secret is credential
collection: it needs the ROE to allow it, lands in evidence as a file, and any later use is a `cred-use` gate
(`rules/core.md` §2/§7/§8). Keychain unlock prompts and password dialogs belong to a human at the console; a command
that blocks on one is stopped, not worked around.

## Two keychain implementations

| | File-based (legacy) keychain | Data protection keychain |
|---|---|---|
| Files | `~/Library/Keychains/login.keychain-db`, `/Library/Keychains/System.keychain` | per-user database managed by `securityd`/`keychainsyncd`; no user-visible file |
| Access control | per-item ACL: a list of trusted applications + partition IDs | `keychain-access-groups` / `application-identifier` entitlement groups |
| Unlock | keychain password (login password by default) | device/user unlock state; item accessibility class (`kSecAttrAccessible…`) |
| API opt-in | default for macOS apps | `kSecUseDataProtectionKeychain` |

The `security(1)` man page on the host is the authority for flags; capture `man security | col -b | head -80` once.

## Steps (live path, attributes only)

1. **Which keychains and how they lock**

   ```bash
   security list-keychains -d user; security list-keychains -d system; security default-keychain
   security show-keychain-info ~/Library/Keychains/login.keychain-db 2>&1   # lock-on-sleep, timeout
   ```
   Lead: a keychain set never to lock (`no-timeout`) on a portable device.

2. **Item inventory without secrets**

   ```bash
   security dump-keychain ~/Library/Keychains/login.keychain-db 2>&1 | tee /workspace/evidence/macos-keychain-login.txt
   security dump-keychain -a /Library/Keychains/System.keychain 2>&1      # -a adds per-item ACLs; no -d
   security find-identity -v -p codesigning                              # signing identities present
   security find-certificate -a -p -c '<name>'                           # PEM out; parse it pod-side with `openssl x509 -noout -subject -dates`
   ```
   `dump-keychain` without `-d` prints attributes (service, account, labels, creation/modification) but not secret
   data. A locked keychain stops here: record it, do not unlock it with a guessed password.
   What the inventory yields: which services store secrets in the login keychain (cloud CLIs, VPN, git, browsers,
   corporate SSO) = the data an attacker with the login password reaches; code-signing identities on a developer Mac =
   a supply-chain asset (route the pipeline side to `skill_load('cicd-methodology')`).

3. **Single-item existence checks.** `security find-generic-password -s <service> -a <account>` prints attributes only;
   adding `-w` or `-g` prints the secret. Run the `-w`/`-g` form only for an item the ROE names or for a fixture you
   created, and capture the output straight to an evidence file, never into the notes.

   **Helpers that ask for others.** *Assumption:* an item is reachable only by the apps its ACL names. When a
   system daemon or vendor helper in that ACL queries the keychain on behalf of whoever messages it, its
   callers inherit the access (NetAuthAgent did this for internet passwords). In the `-a`
   dump, note items whose ACL names a helper or agent, then check how that helper validates its caller
   (`skill_ref('macos-methodology', 'code-signing-xpc')`).

4. **Secrets stored outside the keychain**: app preference plists and dotfiles.
   ```bash
   defaults read <bundle-id> 2>&1 | grep -Ei 'token|secret|passw|apikey|bearer'
   ls -d ~/.aws ~/.netrc ~/.npmrc ~/.pypirc ~/.kube ~/.docker 2>/dev/null; find ~/Library/Preferences -name '*.plist' -mtime -30 | head
   ```
   Pod-side, convert a streamed plist with `plistutil -i <file> -f json` and `jq`. A token in a preference plist
   that the same app could have stored in the keychain is a finding when the value is a live credential
   (verify liveness only as the ROE's credential-use rules allow). Developer and AI tool token files are
   listed in `skill_ref('linux-host-methodology', 'linux-cred-stores')`; on macOS editor stores sit under
   `~/Library/Application Support/{Code,Cursor}/`, and several tools keep the token in the login keychain
   instead of the file.

   **Password managers.** *Assumption:* the login keychain is the only vault. A third-party manager is its
   own trust boundary: a desktop app, a browser extension and the local channel between them, attacked by
   another process as the same user. Inventory only:
   ```bash
   ps ax | grep -iE '1password|bitwarden|keeper'; lsof -U -a -c 1Password 2>/dev/null
   ls "$HOME/Library/Application Support/"{Google/Chrome,Mozilla}/NativeMessagingHosts 2>/dev/null
   ```
   Ask who the app accepts on that channel and what an unlocked vault gives them. A locked vault and a
   channel that verifies the peer's signature are the controls.

5. **Trust settings** (from the baseline) — a user- or admin-domain trust override for an unknown root allows
   interception of the host's traffic by the root's holder; record the subject and validity.

## Authorization Services rights

Privileged helpers ask the system for *rights* (`system.privilege.admin`, `system.preferences`, vendor-defined rights).
Each right has a rule (who may obtain it, whether authentication is required).

```bash
security authorizationdb read system.privilege.admin 2>&1
security authorizationdb read system.preferences 2>&1
security authorizationdb read <com.vendor.right> 2>&1     # rights named in a helper's strings (code-signing-xpc)
```

Read each plist's `class`/`rule`, `group`, `shared` and `authenticate-user`. Lead: a vendor right whose rule lets
`everyone`/`authenticated-user` obtain it where the helper does something only an admin should do. Verification is by
code review of the helper (`skill_ref('macos-methodology', 'code-signing-xpc')`), not by calling it on the target.
Changing a right (`authorizationdb write`) is a `state-change` on the host: lab fixture only.

## Local password material

Local account hashes live in root-only `/var/db/dslocal/nodes/Default/users/<user>.plist`. Collecting them is credential
collection beyond inventory: only when the ROE lists it, as an evidence file in the pod, never printed to notes. A
recovered hash is cracked only through a `crack` gate (`rules/core.md` §2), with `tried` listing what the host's
configuration, sudoers, plists and shell history already gave you. The hash format of modern macOS accounts is
PBKDF2-HMAC-SHA512 (hashcat mode 7100); `skill_ref('web-crypto', 'primitives')` is the identification reference. A
cracked login password also opens the file-based login keychain: record that consequence with the finding.

## Negative controls and false positives

- A keychain holding an item is not a finding; a *reachable* item with a permissive ACL or a recovered unlock secret is.
- Apple's own items (iCloud, Wi-Fi, `com.apple.*`) are context.
- Touch ID in `sudo_local` (`pam_tid.so`) is a convenience control, not a weakness by itself.
- A right that `allow`s something harmless (a preference-pane label) is not a lead; compare to what the helper does.

## Evidence and completion

Evidence: `show-keychain-info`, the attribute dump, identity list, rights plists, and one line per "secret found outside
the keychain" naming path and liveness status. Complete when each keychain on the host is accounted for (listed,
locked/unlocked, inventoried or named as a gap) and each vendor right found in helper strings has a rule read.
