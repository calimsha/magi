# macOS Host Baseline — Patch Gap, Platform Controls, Accounts, Remote Access

Operator-provisioned tools used here: check `command -v ssh`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `macos-methodology`. Everything below is read-only and runs on the Mac (live path); the pod only stores
the output. Record the account each command ran as: output depends on whether that account is standard, admin or root.

## Prerequisites

- A shell on the in-scope Mac with the provided account. Note `id` (admin group membership = gid 80) and whether
  `sudo -n true` works. A command that needs root and cannot get it is a coverage gap (see the spine).
- The operator-supplied security-release index for the patch comparison (do not browse from the target host).

## The baseline table (fill every row, with the command that produced it)

```bash
sw_vers; uname -m                                   # product version, build, arch (arm64 = Apple silicon)
csrutil status                                      # "System Integrity Protection status: enabled."
spctl --status                                      # "assessments enabled" = Gatekeeper on
fdesetup status                                     # "FileVault is On." / Off
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate
/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode
security dump-trust-settings -d 2>&1                # admin-domain trust overrides (added/blocked root CAs)
security dump-trust-settings 2>&1                   # user domain
sharing -l 2>&1 | head -50                          # SMB/AFP/FTP shares defined on the host
lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null             # listeners visible to this account (root sees all)
launchctl print-disabled system 2>&1 | grep -Ei 'ssh|screensharing|remotemanagement|ARDAgent|smb'
defaults read /Library/Preferences/com.apple.loginwindow 2>&1   # autoLoginUser, GuestEnabled, SHOWFULLNAME…
dscl . -list /Users UniqueID | awk '$2>=500'        # local human accounts
dscl . -read /Groups/admin GroupMembership          # who is admin
ls -l /etc/pam.d/sudo /etc/pam.d/sudo_local 2>&1; cat /etc/pam.d/sudo_local 2>&1
sudo -n -l 2>&1                                     # this account's sudo rights (no password prompt)
find / -perm -4000 -type f -exec ls -lO {} + 2>/dev/null   # setuid files; "restricted" = SIP-covered
```

| Row | Healthy value | Lead when | Not a finding when |
|---|---|---|---|
| OS build | latest release for its major, or a major still receiving fixes | the build predates fixes in the advisory index for a component this host exposes (see patch gap below) | an N-1 major the vendor still patches and the build is current for it |
| SIP | `enabled` | `disabled` or `enabled (Custom Configuration)` with listed flags on a non-developer host | a developer or lab Mac whose inventory records SIP off on purpose |
| Gatekeeper | `assessments enabled` | disabled, or MDM `com.apple.systempolicy.control` set to allow anywhere | an in-house unsigned tool rejected by `spctl --assess` (expected) |
| FileVault | On on laptops | Off on a portable device with local data | Off on a headless server whose threat model is documented |
| Firewall | on, stealth mode per policy | off where inbound services listen | off behind the documented network control |
| Listeners | matches the operator's inventory | a service nobody listed (Screen Sharing/ARD, SMB, SSH, a dev server bound to `*:`) | loopback-only listeners |
| Admin group | named humans/service accounts | unexpected or shared members, autologin as an admin | the MDM bootstrap admin the operator documented |
| sudo/PAM | default, or `pam_tid.so` for Touch ID in `sudo_local` | `NOPASSWD` entries, extra `auth` lines in `sudo`/`sudo_local` calling non-Apple modules, writable `/etc/sudoers.d` | `pam_tid.so` alone |
| Setuid files | Apple's set on the sealed volume | any third-party setuid root; an Apple one that takes input from another local process before dropping privileges | Apple tools with no such input |
| Trust settings | empty or the corporate root(s) | a root CA the operator did not list (TLS interception capability) | the documented corporate/proxy root |

**Setuid and name resolution.** *Assumption:* a patched Mac's setuid tools take nothing from an ordinary
user but their arguments. One that resolves a host name (`traceroute6` on macOS 15.2) read answers from an
unprivileged local process, because an environment variable (`DNSSD_UDS_PATH`) moved the resolver's socket,
and did so before it dropped root. Check on the lab Mac whether the host's build still honours the variable, and the order of drop and lookup.

**What the launch and sensor story misses**

- `spctl` answers for a path when you ask; an accept is not proof that running code was assessed or is
  unrevoked: test a revoked ad-hoc signed app through Gatekeeper before relying on it.
- Linux containers on a Mac run inside a VM, so ask whether the host's sensor sees processes in them; do not
  assume it. Record the container tooling installed and who can use it.
- Recent releases may warn when a command is pasted into Terminal: check on the lab Mac, at the host's
  `sw_vers`, before rating a paste-and-run lure.

## Patch gap (do it in the pod, offline)

1. Take `sw_vers` product version and build from the evidence file.
2. In the operator-supplied security-release index, open the release that fixed the *next*
   version for that major, and list entries for components this host actually exposes (`tccd`/Privacy, `Sandbox`,
   `Kernel`, `libxpc`, `Gatekeeper`, `Installer`, `Disk Images`, `Security`).
3. Record each as `fixed-in <release>` with the advisory's own CVE id and wording. A CVE becomes a finding only when its
   precondition is reachable on this host (a local-account attacker, a malicious file the user opens, a network
   service that is listening). Without that reachability record it as a lead and say which precondition is missing.
4. Negative control: the same lookup on a build at the newest release returns no entries → "current on <date>".

Do not run `softwareupdate --list` from the target: it makes host egress to Apple the operator did not approve.

## Accounts, secure token, remote login

```bash
dscl . -read /Users/<user> UniqueID RealName NFSHomeDirectory UserShell AuthenticationAuthority 2>&1
sysadminctl -secureTokenStatus <user> 2>&1          # writes to stderr; "Secure token is ENABLED/DISABLED"
last -20                                            # recent logins; record classes, not personal detail
sudo -n systemsetup -getremotelogin 2>&1            # SSH on/off; may require Full Disk Access
```

- A standard user with a secure token and FileVault unlock rights is normal; an *admin* without a secure token on a
  FileVault Mac is a management gap, not an exploit — record it as configuration.
- `AuthenticationAuthority` shows how the account authenticates (local hash, Kerberos, SSO); a non-local value routes
  the credential question to the directory (`skill_load('ad-methodology')`).
- Password policy: `pwpolicy -getaccountpolicies 2>&1` (root; the format differs by release). Record absence of a
  lockout/complexity policy against the ROE's standard; never test it by guessing passwords on a real account.

## Evidence

One file per row-group, e.g. `evidence/macos-baseline-platform.txt`, headed by the host/account/`sw_vers` line. A
row whose command failed keeps the error text in the file; that is the coverage-gap proof.

## Stop/gate criteria

- Every row has a value or a named gap → baseline complete; proceed to the branch the leads point at.
- SIP off, Gatekeeper off or a stray root CA on an *engagement* host → surface immediately in the hand-back.
- Never change a setting to "see what happens": `systemsetup -set…`, `defaults write`, `csrutil` are state changes
  (spine gate table) and run only on a lab Mac fixture.

Next: `skill_ref('macos-methodology', 'tcc-privacy')`, `skill_ref('macos-methodology', 'keychain-authorization')`,
`skill_ref('macos-methodology', 'launchd-mdm')`.
