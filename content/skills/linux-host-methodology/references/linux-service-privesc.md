# Linux Privesc Through Privileged Services

A root daemon or a root-run tool does the work for a less privileged caller, so the flaw is in what it
accepts from that caller, not in a SUID bit or a kernel. Enumeration below is read-only; anything that
mounts, installs or edits is a `state-change` gate with its fixture registered first (`rules/core.md` §2).
SUID, capabilities, cron, sudo rules, kernel and containers: `references/linux-privesc.md`.

## polkit: who counts as sitting at the machine

**Assumption:** D-Bus and polkit are a desktop-app concern, and a remote shell gets nothing from them.
Many actions are granted with no password to an *active* local session (`allow_active: yes`); udisks
grants mounting and unlocking removable media that way.

**Signal:** `udisksd` (installed by default on many servers too), `packagekitd` or NetworkManager running; a
desktop stack; custom `.rules` files.

```bash
loginctl show-session "$XDG_SESSION_ID" -p Active -p Remote -p Seat
pkcheck --action-id org.freedesktop.udisks2.filesystem-mount --process $$; echo $?   # asks, does nothing: 0 = granted, 2 = would ask for a password
pkaction --verbose | grep -B8 -E 'implicit active: +yes'                              # what a seat gets free
grep -rnE 'polkit\.Result\.YES|isInGroup|isInNetGroup' /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d
busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager CanSuspend   # "yes" = active seat, "challenge" = not
```
`/etc/polkit-1/rules.d` is often closed to ordinary users: "Permission denied" is a gap, not "no rules".

**Proof:** a root-side effect the account should not have: a rule or action that lets this user manage a
unit, install a package or run its own SUID file from a mounted file system. **Not it:** an active seat
mounting a USB stick (design; udisks adds `nosuid,nodev`); `auth_admin*`; "challenge" over SSH.

**Siblings:**
- The seat is decided by session variables. A PAM stack that reads the user's `~/.pam_environment` before
  `pam_systemd` lets an SSH login set `XDG_SEAT` and `XDG_VTNR` and be treated as active. Read the order in
  `/etc/pam.d/sshd` and its includes: `user_readenv=1`, or Linux-PAM before 1.4.0, where reading is the
  default. Debian and Ubuntu read it last, after `pam_systemd`: not it. Proof: a login with your own file in
  place (`state-change`, file removed after), then `CanSuspend` turns from "challenge" to "yes".
- A mount the daemon makes for its own work (a resize) may lack `nosuid`, so an image the caller supplied
  exposes its SUID files meanwhile. Compare the udisks and libblockdev package versions with the distro's
  notices; trying it mounts and resizes an image, so only on an approved host.
- A custom rule keyed on a group anyone can join or a user name that can be created.

## PAM lines that run or read something

**Assumption:** PAM only checks passwords. A stack also runs programs, loads modules and reads
environment and namespace files, as root, at every login, `su` or `sudo`.

```bash
grep -rnE 'pam_(exec|env|script|namespace|mount|python)\.so|envfile=|user_readenv' /etc/pam.d /etc/pam.conf
find /etc/pam.d /etc/security /usr/lib*/security /usr/lib/*/security \( ! -user root -o -perm -002 \) -ls 2>/dev/null
ls -ld <SCRIPT_OR_ENVFILE> <ITS_DIRECTORY>
```

**Proof:** a script, module, config or directory in that chain that this account can write, or input it
controls reaching the module; the trigger (a root login) is shown only on an approved host. **Not it:**
`pam_unix`, `pam_systemd`, `pam_limits`, distro-default `pam_env` on root-owned files.

## Package managers behind a sudo rule

**Assumption:** a rule for "install updates" grants only updating. The tool runs hooks and package code
as root and takes configuration on its command line or from variables.

**Where:** `sudo -l` naming `apt`, `apt-get`, `dpkg`, `dnf`, `yum`, `pip`, `npm`, `gem`, `snap`.

| Tool | What it accepts |
|---|---|
| `apt`, `apt-get` | `-o APT::Update::Pre-Invoke::=<cmd>`; `APT_CONFIG` where `SETENV` applies |
| `dpkg` | `--pre-invoke=<cmd>`; a `.deb`'s maintainer scripts |
| `pip`, `npm`, `gem` | build and lifecycle scripts of a local directory or archive (some npm versions drop root for them: let the script print `id`) |
| `dnf`, `yum` | a local package's scriptlets, plugin configuration |
| `snap` | a local snap's install hook, with `--dangerous --devmode` |

**Test:** read the rule's argument list. A rule with no arguments accepts any; a rule that lists them matches
exactly, unless it holds a wildcard or a `^…$` regular expression. **Proof** on an approved host: the hook
runs `id` as root. After the hook apt goes on with the update, so give it no sources and keep the lists:

```bash
sudo -n apt-get update -o APT::Update::Pre-Invoke::=/usr/bin/id \
  -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/dev/null -o APT::Get::List-Cleanup=0
```
The other rows install something: `state-change`, with the removal registered first.

**Not it:** pinned arguments with `env_reset`; `""` in the rule (no arguments at all).

## Next steps

Root obtained → `skill_ref('linux-host-methodology', 'linux-discovery')`, then
`skill_ref('linux-host-methodology', 'linux-cred-stores')`.
