# macOS launchd, Background Items and MDM Profiles

Operator-provisioned tools used here: check `command -v ssh`, `command -v plistutil`, `command -v jq`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `macos-methodology`. Inventory is read-only. Loading, unloading or editing a job
(`launchctl bootstrap`/`bootout`/`load`/`unload`, writing a plist), installing a profile, and `sfltool resetbtm` are
state changes or worse (spine gate table) — lab fixtures only, and a persistence *demonstration* is never installed
on an assessed host.

## What runs, and as whom

launchd loads jobs from property lists:

| Location | Runs as | Notes |
|---|---|---|
| `/System/Library/LaunchDaemons`, `/System/Library/LaunchAgents` | root / login user | sealed system volume; read, never a finding |
| `/Library/LaunchDaemons` | root at boot | the privilege-escalation surface |
| `/Library/LaunchAgents` | each login user | runs in every user's session |
| `~/Library/LaunchAgents` | that user | user-writable by design; persistence, not escalation |

launchd's rule: globally installed daemons and agents must be owned by root and no job plist may be group- or
world-writable. That is the control to test, on the build in front of you. Since macOS 13 apps register helpers through
`SMAppService`, which surfaces them in Background Task Management rather than as plists you wrote: inventory both.

## Steps (live path)

1. **Plist ownership and mode**

   ```bash
   for d in /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents; do
     for p in "$d"/*.plist; do stat -f '%Su:%Sg %Sp %N' "$p"; done; done 2>&1
   ```
   Lead: any `/Library/*` plist not `root:wheel` or with a `w` in the group/other bits (Apple's own rule above).

2. **Program-path escalation (the finding most worth the time).** For each `/Library/LaunchDaemons` job, resolve the
   executable and check that no non-root principal can replace it *or any directory above it*:

   ```bash
   plutil -extract ProgramArguments.0 raw -o - "$p" 2>/dev/null || plutil -extract Program raw -o - "$p"
   ls -ld "<program>" "$(dirname "<program>")" "$(dirname "$(dirname "<program>")")"
   plutil -p "$p" | grep -E 'WatchPaths|QueueDirectories|StartCalendarInterval|KeepAlive|RunAtLoad|EnvironmentVariables'
   ```
   Lead: root job whose program, parent, or a referenced script/config is writable by the assessed account or the
   `admin` group where the account is a standard user; `EnvironmentVariables` that set `DYLD_*`/`PATH` for a root job;
   `WatchPaths`/`QueueDirectories` pointing at user-writable directories (job triggers on attacker-controlled input).
   Negative control: Apple-signed program on the sealed volume, root-owned parents → clean.

   **The program inside an app bundle.** *Assumption:* `/Applications` is install-only. A dragged-in app
   belongs to the user who copied it, and `/Applications` itself is `admin`-writable, so its POSIX mode lets
   any admin rename even a root-owned bundle there. A root job whose program, helper or loaded resource sits
   in `/Applications/<App>.app`, or in an updater's staging directory, hands that account root at next start
   or update. Run the `ls -ld` chain over the bundle and staging paths.
   POSIX write is not enough on macOS 13+, where App Management (TCC) guards signed bundles against other
   apps: prove the swap with a fixture on the lab Mac, including renaming the whole bundle aside. *Not it:*
   a `root:wheel` helper in `/Library/PrivilegedHelperTools`.

   **Launch constraints.** A signature can pin who may launch a binary (enforced since macOS 13.3) and which
   libraries it loads (since 14); `SpawnConstraint` in a job plist pins which executable launchd may start for
   it (since 14). Where the constraint is not met, the swapped or copied executable does not start:

   ```bash
   plutil -p "$p" | grep -A8 SpawnConstraint; launchctl print system/<label> | grep -i lwcr
   log show --last 1h --predicate 'eventMessage CONTAINS "Launch Constraint"'
   ```
   A violation logged as `enforcing` is the control working, not a bug; `not enforcing` means it was logged and
   the process ran. A writable path with no constraint is the lead: App Management may still stop the swap.

3. **Live state.** `launchctl print system | head -60`, `launchctl print system/<label>`, `launchctl print gui/$(id -u)`.
   `print-disabled` (baseline) shows overrides. Only inspect: `bootstrap`/`bootout` are the state changes.

4. **Background Task Management dump** (macOS 13+): `sudo sfltool dumpbtm` (undocumented in the man page): run it
   on the host, capture the version, and treat the format as unstable. It lists login items, launch agents/daemons and
   who registered them (developer, MDM-managed flag). `sfltool resetbtm` wipes the store: `destructive`, never run on a target.
   Lead: items with no identifiable developer, items registered from user-writable app locations, items present in
   the dump but absent from the plists you inventoried (registered through `SMAppService`).

5. **Login items and old-style hooks**: `osascript -e 'tell application "System Events" to get the name of every login item'`
   needs Automation consent (a TCC prompt a human answers; do not run it unattended), so prefer the BTM dump. Also read
   `defaults read /Library/Preferences/com.apple.loginwindow` for `LoginHook`/`LogoutHook` (legacy mechanisms: confirm
   on the build whether the login window still honours them before rating a hit) and `crontab -l`, `ls /etc/periodic/*`.

## Configuration profiles and MDM

```bash
profiles status -type enrollment 2>&1            # DEP/ADE enrolment, "MDM enrollment: Yes (User Approved)"
sudo -n profiles show 2>&1                       # installed profiles and payloads (device scope needs root)
system_profiler SPConfigurationProfileDataType 2>&1
```
(`profiles renew -type enrollment` re-fetches enrolment: a state change.)

Per profile record identifier, organisation, scope (device/user), and the payload types; read these Apple-documented
payloads as control claims, then compare each against the live state from the baseline:

| Payload type | Claim to verify |
|---|---|
| `com.apple.TCC.configuration-profile-policy` (PPPC) | which clients hold Full Disk Access/Accessibility/AppleEvents by policy → cross-check TCC.db (`skill_ref('macos-methodology', 'tcc-privacy')`); camera/microphone/`ListenEvent` can only be denied |
| `com.apple.servicemanagement` | managed login items/background items auto-allowed by rule (team id, bundle id, path prefix): a rule on a path prefix a user can write to auto-allows anything placed there |
| `com.apple.security.root` | root CA installed by the profile → matches the trust-store review |
| `com.apple.systempolicy.control` | Gatekeeper setting the profile enforces |
| `com.apple.security.pkcs1`, FileVault payloads | certificate and recovery-key escrow settings, as the profile states them |

Payload keys: `servicemanagementmanagedloginitems`, `certificateroot`, `systempolicycontrol`,
`privacypreferencespolicycontrol`. Several PPPC services (Accessibility, Camera and others) are "Deprecated: macOS 27+" in favour of the
declarative `Privacy` key of `com.apple.configuration.app.settings`: on such builds read both the legacy profile and the
declarative configuration.

### Platform SSO: the Mac holds an Entra token

**Assumption:** Entra primary refresh tokens are a Windows concern. With Platform SSO (an extensible SSO
extension plus Company Portal) a Mac signs in at the OS level, and a user-level process that satisfies or
gets past the broker's caller check can ask for an SSO cookie; with an MFA claim, and an access token that
carries no device ID, it can register further devices, which outlives the stolen cookie. **Signal:** an
Intune-managed Mac with an `extensiblesso` payload.

```bash
sudo -n profiles show -type configuration -output stdout-xml 2>&1 | grep -iE -A1 'extensiblesso|AuthenticationMethod|TeamIdentifier'   # device scope needs root
app-sso platform -s           # registration and user state; output may contain identifiers
ps ax | grep -iE 'AppSSO|Company Portal|BrowserCore'
```
Those are the review. Requesting a cookie or token is credential collection, needs a tool asked for with
`gate_request(kind="operator")`, and is proven only inside the authorised tenant; what a Mac's token is worth
there: `skill_ref('cloud-azure-methodology', 'endpoint-tokens-prt')`. *Not it:* SSO configured with no
registered user (`(null)` user configuration).

**Routes that reach a PRT cookie as a standard user.** First read, no gate: the native-messaging manifest names the
`BrowserCore` binary and the extensions it serves, and the profile names the applications the SSO extension answers.

```bash
cat /Library/Google/Chrome/NativeMessagingHosts/*browsercore*.json "/Library/Microsoft/Edge/NativeMessagingHosts/"*browsercore*.json 2>/dev/null
sudo -n profiles show -type configuration -output stdout-xml 2>&1 | grep -iE -A1 'AppPrefixAllowList|AppAllowList|Enable_SSO_On_All_ManagedApps'
```

Each route below collects a credential: the gate above, a test account, and the user's own desktop session.
- **A browser you start** — Chrome or Edge, headless, with a fresh profile and the Microsoft SSO extension loaded; script in
  the extension calls `chrome.runtime.sendNativeMessage` with a `GetCookies` request. Only the official browsers pass.
  Delete the profile afterwards.
- **`BrowserCore` and a `codesign` found through `PATH`** — it looks up its parent with `NSRunningApplication`, then runs
  `codesign -dv` on it and compares bundle and team ID with a list. Start it from a small GUI application of yours (a
  shell is not a running application and is refused), with `PATH` set to a directory whose `codesign` prints Chrome's
  identity. Watch which `codesign` runs: if it is `/usr/bin/codesign`, the build does not resolve it through `PATH`.
  A patched copy of `BrowserCore` fails, since the SSO agent checks the copy's own signature.
- **An allowed application** — an allow-list prefix wide enough to cover an application you can sign or script: ask from
  that one.

*Proof:* the answer holds `x-ms-RefreshTokenCredential` and signs in to the test tenant. *Not it:* an answer without a
cookie; a cookie Conditional Access refuses. *Siblings:* the same request on Windows and what the cookie is worth:
`skill_ref('cloud-azure-methodology', 'endpoint-tokens-prt')`; Linux: `skill_ref('linux-host-methodology', 'linux-entra-intune')`.

A profile in `profiles show` that the host does not enforce (unsupervised host ignoring a
supervised-only restriction, a user-removed profile, conflicting payloads where deny wins) is a *claim*; confirm the
effect from live state (`spctl --status`, `fdesetup status`, TCC.db) before reporting the control as present or absent.

## Negative controls and false positives

- Vendor agents (EDR, VPN, MDM binary) legitimately run as root from `/Library`: flag ownership/writability, not
  existence.
- A user-writable `~/Library/LaunchAgents` entry is the user's own scope; it is persistence evidence only when the ROE
  covers persistence review, never an escalation.
- A profile-managed Mac with a deliberately relaxed Gatekeeper on a developer pool is a documented exception.

## Evidence and completion

Evidence: the stat listing, program-path chain for each root job, the BTM dump file, `profiles` output and the payload
checks with live-state corroboration. Complete when every `/Library/LaunchDaemons` job has its program path chain
checked, each profile has its payload list reconciled with live state, and every lead is marked
confirmed/unconfirmed with the command that decides it.
