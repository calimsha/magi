# Linux Credential Stores — Harvesting (root stage)

Read before cracking: metadata, agents/tickets/tokens and the app's own decryption paths first; offline cracking only behind `gate_request(kind="crack", …)`. SSH agents, keys and certificates: `references/linux-ssh-creds.md`. Getting to root: `references/linux-privesc.md`; host gathering: `references/linux-discovery.md`; close-out: `references/linux-cleanup.md`.

## Credential Harvesting

Elevated credential extraction for lateral movement. Most techniques below require root — if you're not
there yet, see `references/linux-privesc.md`; agent access and a user's own unlocked stores can instead
be available in that user's existing session. **Read before cracking**: enumerate metadata, existing
agents/tickets/tokens and application decryption paths first, then reuse an already-valid credential for
one approved read-only authentication. Print fingerprints and identity metadata, not secret values.
Offline cracking is a separate last resort requiring
`gate_request(kind="crack", target=<TARGET>, tried=<READ_AND_REUSE_STEPS>, next_step=<CRACK_PLAN>)`;
never start John/hashcat before that approval.

### /etc/shadow

Start with file metadata. Only after the crack gate, register the crackable extract with
`record_fixture`, create it in approved storage, and add its verified deletion to `record_cleanup`.
Keep hash values out of terminal captures and the ledger.

```bash
ls -l /etc/passwd /etc/shadow

# GATED offline-crack lane only, after the gate above and fixture/cleanup registration
/opt/tools/john/run/unshadow /etc/passwd /etc/shadow > <APPROVED_EXTRACT_PATH>

# Identify the hash mode from the $id$ prefix
# $1$ = MD5 (500), $5$ = SHA-256 (7400), $6$ = SHA-512 (1800)
# $y$ = yescrypt — John supports it natively; hashcat support is version-dependent,
#        so if your hashcat build rejects -m for $y$, use john
hashcat -m 1800 <APPROVED_EXTRACT_PATH> <APPROVED_WORDLIST>
/opt/tools/john/run/john --wordlist=<APPROVED_WORDLIST> <APPROVED_EXTRACT_PATH>
```

### Before Root: What Other Users' Processes Show

**Assumption:** another user's process is opaque, because `/proc/<pid>/environ` needs its owner.
`cmdline` is world-readable, so passwords passed as arguments by backup jobs, hooks, panels and database
clients are visible to every local user. **Signal:** shared hosting, cron and timers, CI or database host.

```bash
grep -a ' /proc ' /proc/mounts                                             # hidepid= closes this
ps -eo user,pid,args | grep -Ei 'pass(wd)?|token|secret|api[-_]?key|:[^/@ ]+@'   # re-run across a job window
systemctl show '*' -p Id -p Environment 2>/dev/null | awk -v RS= 'tolower($0) ~ /environment=[^\n]*(pass|token|secret|key)/'   # unit variables, any user
id; journalctl --no-pager -n 500 2>/dev/null | grep -Ei 'password=|token='  # adm / systemd-journal read the journal
```

**Proof:** a live secret belonging to another UID, used once as `cred-use` allows. **Not it:** a client
that overwrites its argument (shows `x`), a path to a secret file rather than the secret.

### GNOME Keyring, KWallet and Secret Service

GNOME Keyring, KWallet and other providers such as KeePassXC can expose secrets through the
freedesktop Secret Service D-Bus API. Root on the host is not the same as membership in the user's
unlocked desktop session: use the same UID and that session's `DBUS_SESSION_BUS_ADDRESS`/`XDG_RUNTIME_DIR`;
do not force an unlock prompt or kill the desktop process. Enumerate providers and item metadata first.

```bash
ps -eo user,pid,comm,args | grep -E 'gnome-keyring|kwallet|ksecretd|keepassxc' | grep -v grep
find /home /root -maxdepth 7 \
  \( -path '*/.local/share/keyrings/*' -o -path '*/.local/share/kwalletd/*' \
     -o -path '*/.kde/share/apps/kwallet/*' \) -ls 2>/dev/null

# In the approved user's existing D-Bus session, using attributes learned from the application:
# Prints item details, not the secret. Locked items are skipped without --unlock.
secret-tool search --all <ATTRIBUTE> <VALUE>

# KWallet folder/entry names only (default folder: Passwords)
kwallet-query --list-entries kdewallet
```

`secret-tool lookup` and `kwallet-query --read-password` print the actual secret; use them only inside
an approved credential-consumption flow, never as terminal evidence. Likewise, `secret-tool search
--unlock` can unlock items and trigger user interaction, so it needs explicit approval. An on-disk
`login.keyring` or `.kwl` is not the first cracking target: an already-unlocked daemon or the
application's own libsecret/KWallet path is lower-impact.

### Kernel Keyrings and `KEYRING:` Kerberos Caches

Linux user/process/session keyrings can hold authentication material in kernel memory. Discovery and
read permission are separate: possession, UID, key type, session and user namespace all matter, and a
root shell does not make an unreachable user's session keyring appear in `@s`.

```bash
# Key/keyring metadata visible to this process; no payload
cat /proc/keys
keyctl show @s       # session keyring
keyctl show @u       # UID's user keyring

# Only for an approved key whose type permits reading and with suitable permission.
# Payload is secret/raw output: feed approved protected handling, not terminal/ledger evidence.
# keyctl print <KEY_SERIAL>
```

For MIT Kerberos, prefer the library's cache interface over parsing raw keys. `KEYRING:` can name
process, thread, session, user or persistent-per-UID collections; `KRB5CCNAME` selects the exact cache,
and `klist` verifies principal/expiry without exposing ticket bytes. Reuse that same cache name with an
approved Kerberos client rather than exporting tickets.

```bash
KRB5CCNAME='KEYRING:persistent:<UID>' klist
KRB5CCNAME='KEYRING:session:<CACHE_NAME>' klist
KRB5CCNAME='KEYRING:persistent:<UID>' klist -l   # list a collection's caches where supported
```

The persistent cache survives logout only until credentials expire. Other caches are tied to their
session or user keyring and can disappear when that session ends. A ticket and a website that asks `Negotiate`:
`skill_ref('ad-methodology', 'kerberos')` § A Kerberos ticket to a website.

### Cloud CLI Credentials

Enumerate files without printing their contents, then try the provider CLI's existing identity against
an approved account/project and a read-only identity call. This covers long-lived keys, SSO/refresh-token
caches and workload credentials without turning every cache into an offline extraction job.

```bash
# Metadata only: paths, owners and sizes
find /home /root -maxdepth 6 -type f \
  \( -path '*/.aws/credentials' -o -path '*/.aws/config' -o -path '*/.aws/sso/cache/*' \
     -o -path '*/.azure/azureProfile.json' -o -path '*/.azure/msal_token_cache.json' \
     -o -path '*/.azure/msal_token_cache.bin' -o -path '*/.azure/service_principal_entries.json' \
     -o -path '*/.azure/service_principal_entries.bin' -o -path '*/.azure/accessTokens.json' \
     -o -path '*/.config/gcloud/credentials.db' -o -path '*/.config/gcloud/access_tokens.db' \
     -o -path '*/.config/gcloud/application_default_credentials.json' \
     -o -path '*/.kube/config' \) -exec ls -l {} + 2>/dev/null
ls -l /var/run/secrets/kubernetes.io/serviceaccount/ 2>/dev/null

# Approved account/project only; identity metadata, not access-token output
aws sts get-caller-identity --profile <APPROVED_PROFILE>
az account show --output table
gcloud auth list --filter=status:ACTIVE --format='value(account)'
kubectl config current-context
```

Azure CLI 2.30+ uses MSAL and no longer generates `accessTokens.json`, so the legacy file is only a
compatibility check. Current source defaults Linux to plaintext `msal_token_cache.json` and
`service_principal_entries.json`; enabling `core.encrypt_token_cache` instead uses `.bin` with libsecret
on Linux, returning this lane to Secret Service. Do not call `az account get-access-token` for evidence:
let an approved Azure CLI/SDK read use the cache without printing a bearer token. AWS also caches IAM
Identity Center tokens under `~/.aws/sso/cache`; GCP ADC may additionally come from
`GOOGLE_APPLICATION_CREDENTIALS` or the attached service identity, so inspect approved process metadata
as well.

### Developer and AI Tool Tokens

**Assumption:** modern tokens live in the cloud CLIs. A developer or CI host holds as many in forge,
registry, secret-manager and coding-agent files, in plain text. **Signal:** a workstation, a runner, any
account that ran `docker login`, `npm publish` or an AI CLI.

```bash
# Metadata only
for h in /root /home/*; do ls -l "$h"/{.git-credentials,.config/gh/hosts.yml,.config/glab-cli/config.yml} \
  "$h"/{.docker/config.json,.config/containers/auth.json,.npmrc,.pypirc,.cargo/credentials.toml} \
  "$h"/{.vault-token,.terraform.d/credentials.tfrc.json,.config/sops/age/keys.txt} \
  "$h"/{.claude.json,.claude/.credentials.json,.codex/auth.json,.gemini/oauth_creds.json} \
  "$h"/.config/{Code,Cursor}/User/globalStorage/state.vscdb; done 2>/dev/null
ls -l /run/user/*/containers/auth.json 2>/dev/null                          # Podman's default login file
sqlite3 -readonly <state.vscdb> 'SELECT key FROM ItemTable;'                # editor and extension entries, keys only
```

`~/.claude.json` and project `.mcp.json` also carry MCP server environment variables and headers. A tool
pointed elsewhere (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `DOCKER_CONFIG`) keeps its file there.
**Proof:** one approved identity call by the owning tool (`gh auth status`, `npm whoami`); never print
the token. **Not it:** a login file naming an account with no token (kept in the OS keyring), an expired
one, a `secret://` editor value (encrypted; its key is in the keyring, or, with `--password-store=basic`,
derived from a value fixed in Chromium: obfuscation only).
What agent transcripts and session files hold: `skill_ref('llm-testing-recon', 'pipeline-code-siem')`.

### Browser Credential and Session Stores

Enumerate every profile, not only `Default`, and distinguish saved-password databases from live session
cookies/tokens. Do not close a user's browser to unlock SQLite files or copy an entire profile.

```bash
# Chromium/Chrome saved passwords and cookies (all profiles)
find /home /root -type f \
  \( -path '*/google-chrome/*/Login Data' -o -path '*/chromium/*/Login Data' \
     -o -path '*/google-chrome/*/Network/Cookies' -o -path '*/chromium/*/Network/Cookies' \) \
  -exec ls -l {} + 2>/dev/null

# Firefox saved-login pair and session cookie database
find /home /root -type f \
  \( -path '*/firefox/*/logins.json' -o -path '*/firefox/*/key4.db' \
     -o -path '*/firefox/*/cookies.sqlite' \) -exec ls -l {} + 2>/dev/null
```

On Linux, Chromium can use GNOME libsecret, KWallet 4/5/6 or its plaintext `basic` store depending on
the desktop and launch configuration. Resolve that backend through the existing desktop/Secret Service
lane above instead of assuming `Login Data` is independently decryptable. Firefox uses `logins.json`
with the matching `key4.db`; a configured Primary Password adds another gate, while an already-unlocked
application session may provide legitimate read access first. Cookies are separate reusable session
material even when no saved password exists. Keep extraction to the approved site/profile and record the
extract path for cleanup.

### Application Configs with Embedded Secrets

```bash
grep -rilE "password|passwd|secret|token" /etc /opt /var/www /srv 2>/dev/null | head -30
find / \( -name "*.env" -o -name ".env.*" -o -name "wp-config.php" -o -name "database.yml" -o -name "settings.py" \
  -o -name "docker-compose.y*ml" -o -name "vault.yml" -o -name "secrets.yml" -o -name group_vars \) 2>/dev/null
docker inspect --format='{{json .Config.Env}}' $(docker ps -q) 2>/dev/null
find / -name config -path '*/.git/*' -exec grep -lE "://[^/]+:[^/]+@" {} + 2>/dev/null
```

### Encrypted-at-Rest Secrets — Replicate the App's Own Decryption

A secret store on disk is often *encrypted*, but the compromised app holds everything needed to
decrypt it — the key (in a `.env`/config) and the scheme (in its source). Don't treat an encrypted
blob as a dead end: **read the app's own decrypt path and mirror it.** Common shape — a key in
`.env`, an AES-CBC blob with the IV prepended:

```bash
# find the key and the ciphertext, then read the decrypt code for algorithm, mode, IV layout and KDF
grep -riE 'SECRET_KEY|ENCRYPTION_KEY|MASTER_KEY|decrypt' /opt /var/www /srv 2>/dev/null
```

You now run as the app that encrypted it: replicate its exact decrypt path. Don't stop at "it's encrypted."

### Kerberos

```bash
# Active tickets
klist 2>/dev/null

# Cached ticket files
find /tmp -name "krb5cc_*" 2>/dev/null
ls -la /tmp/krb5cc_* 2>/dev/null

# Keytab files (service account keys — high value)
find / -name "*.keytab" -o -name "krb5.keytab" 2>/dev/null
cat /etc/krb5.conf 2>/dev/null
```
