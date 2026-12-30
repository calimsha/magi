# Linux Joined to Entra ID and Intune

Two stacks: Himmelblau (PAM/NSS sign-in, root daemons, Intune policy) and Microsoft's `intune-portal` with `microsoft-identity-broker` (tokens for the signed-in user). Local privesc baseline: `references/linux-privesc.md`; privileged services: `references/linux-service-privesc.md`; keyrings and Kerberos caches: `references/linux-cred-stores.md`.

First read, as any user:

```bash
dpkg -l 2>/dev/null | grep -iE 'himmelblau|intune|identity-broker' || rpm -qa | grep -iE 'himmelblau|intune|identity-broker'
systemctl list-units --all | grep -iE 'himmelblau|intune|identity'
ls -l /etc/himmelblau/himmelblau.conf /run/intune/daemon.socket 2>/dev/null
```

The version ranges below say where to test first. A distribution may backport a fix or ship none: the test decides, not the number.

## The Himmelblau root daemon follows a user's symlink in `/tmp`

**Assumption:** the root daemon writes the Kerberos cache only to a path it owns.
**Signal:** `himmelblaud-tasks` runs, `systemctl show himmelblaud-tasks -p PrivateTmp` answers `no`, and `/tmp/krb5cc_<uid>` appears after a sign-in. Test first below 3.1.0, and below 2.3.8 on the 2.x branch.
**Where:** any local account that signs in through Himmelblau; the daemon creates and `chown`s `/tmp/krb5cc_<uid>` at enrolment and re-authentication.
**Test:** read-only: the version, `PrivateTmp`, `ls -ld /tmp/krb5cc_*` and `sysctl fs.protected_symlinks`. At `1` the kernel stops root from following your symlink when it is the last component of a path in a sticky `/tmp`, but not when it is a directory in the middle of one. Then, as `state-change`, with a root-owned empty canary directory the operator creates: move your own cache aside, `ln -s <canary-dir> /tmp/krb5cc_$(id -u)`, and sign in again through PAM. Never aim the link at a system directory: `chown` on `/etc` breaks the host.
**Proof:** `stat -c '%U %n' <canary-dir>` shows your user as owner, or a cache file written by root inside it. Remove the link and the canary, put the cache back.
**Not it:** a `krb5cc_<uid>` you own; a link that stays and a canary still owned by root; a cache written by SSSD or another PAM module.
**Siblings:** any root daemon that writes a predictable name in `/tmp` (`references/linux-service-privesc.md`).

## Himmelblau opens a session for a user other than the one who signed in

**Assumption:** the account that completes the Entra sign-in is the Linux user requested.
**Signal:** sign-in uses the device-code prompt; two accounts of the same Entra domain have a home on the host. Test first from 2.0.0 to 3.1.4, and up to 2.3.10 on the 2.3 branch.
**Where:** SSH, console and `su` through the Himmelblau PAM module.
**Test:** two test accounts, A and B (`cred-use`). Request a session as B (`ssh B@<host>`), then complete the device-code prompt with A's credentials.
**Proof:** `id` in the session shows B's UID.
**Not it:** A's name mapped to B by configuration; a local account named like B; B's own cached sign-in.
**Siblings:** one UID for two identities, below.

## Himmelblau accepts a wrong Hello PIN while offline

**Assumption:** a PIN that does not unlock the Hello key is refused with or without network.
**Signal:** `enable_hello` is not `false` in `/etc/himmelblau/himmelblau.conf`, and you have the console. Test first from 0.9.10 to 0.9.16.
**Where:** a laptop or console host whose user enrolled a PIN.
**Test:** a test account with a PIN, on a host you may take off the network (`state-change`). Disconnect it and type a wrong PIN once; then repeat online as the control. Reconnect.
**Proof:** a local session offline with the wrong PIN, and a refusal online.
**Not it:** the right PIN offline; a password accepted from the offline cache. Missing SSO after an offline sign-in is expected.

## Intune policy, device ID and IPC reach Himmelblau's root daemon

**Assumption:** only the tenant's administrators decide what the root daemon runs.
**Signal:** policy scripts applied by `himmelblaud-tasks`; a cache or socket a normal user can write to. Test first below 4.0.11; on an older branch read the package's changelog, then test all the same.
**Where:** Intune-managed hosts running Himmelblau.
**Test:** read-only, with `getent passwd <user-A> <user-B>` to compare the UIDs of two Entra users:

```bash
find / -xdev -ipath '*himmelblau*' -writable ! -type l 2>/dev/null   # a cached policy or script you can change
ss -xl | grep -i himmelblau                                           # the daemon's sockets, then ls -l each
```

A writable script that root runs: append a line that creates a canary file, wait for the next policy pass, restore the script (`state-change`). A socket: use the shipped client (`aad-tool`), and record which operations the daemon grants without a password. Crafted device IDs and oversized frames only on an owned VM: they change the device record or stop the daemon, and sign-in with it.
**Proof:** the canary file owned by root; or two Entra users with one UID, where the second reads the first's files.
**Not it:** a script the tenant deploys as root; a writable cache that root never executes; a duplicate UID made by two directory back ends.
**Siblings:** a logon script that fails: test whether sign-in is still granted when the script returns an error.

## Any process in the session gets tokens from microsoft-identity-broker

**Assumption:** the refresh token in the keyring is out of reach for other programs of the same user.
**Signal:** `microsoft-identity-broker` installed and a user signed in to `intune-portal` or Edge; the keyring unlocked.
**Where:** the user's session D-Bus: name `com.microsoft.identity.broker1`, path `/com/microsoft/identity/broker1`. The broker keeps its refresh token and device certificate in the user's Secret Service keyring. Broker 2.5 and later ships `dsreg`, which manages the device registration.
**Test:** from code running as that user, in the session (`DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus` from SSH). Read-only first:

```bash
busctl --user list | grep -i identity
busctl --user introspect com.microsoft.identity.broker1 /com/microsoft/identity/broker1
busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked
```

Then ask for the SSO cookie with [linux-entra-sso](https://github.com/siemens/linux-entra-sso) (operator-provisioned): `python3 ./linux-entra-sso.py --interactive getAccounts`, then `acquirePrtSsoCookie`. The cookie signs in as that user: a test account, or `cred-use` first.
**Proof:** the cookie signs in to `login.microsoftonline.com` with no password. What it is worth and what blocks its replay: `skill_ref('cloud-azure-methodology', 'endpoint-tokens-prt')`.
**Not it:** `Locked` true, or a sign-in window opening instead of an answer; a list of accounts with no token. Leave `dsreg` alone on a client: unjoining and `--cleanup` are `destructive`.
**Siblings:** check-in needs the user's session and an unlocked keyring, so read the device's last check-in date before trusting its compliance state; platform scripts from Intune run as root: look for secrets in their logs and for files they leave writable, `/etc/xdg/autostart` included.
