# macOS TCC — Grant Review and Privilege Inheritance

Operator-provisioned tools used here: check `command -v sqlite3`, `command -v rcodesign`, `command -v llvm-objdump-19`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `macos-methodology`. Reading and copying TCC.db is read-only; `tccutil reset` and any
granting UI interaction are state changes on a registered lab fixture only.

## What TCC is, and what is documented

Transparency, Consent and Control (`tccd`) decides whether a *process* may reach a protected resource (files in
Desktop/Documents/Downloads, removable and network volumes, Full Disk Access, camera, microphone, screen capture,
Input Monitoring, Accessibility, Automation, App Management). Grants are keyed to the requesting code identity and stored
in two SQLite databases:

- user: `~/Library/Application Support/com.apple.TCC/TCC.db`
- system: `/Library/Application Support/com.apple.TCC/TCC.db`

Apple documents the *MDM-facing* policy (the PPPC payload, `com.apple.TCC.configuration-profile-policy`, service names
such as `SystemPolicyAllFiles`, `Accessibility`, `AppleEvents`, `ListenEvent`, `ScreenCapture`), not the TCC.db schema:
table and column names, `auth_value`/`auth_reason` meanings and the `kTCCService…` strings change between releases.
Run `PRAGMA table_info(access);` on the copy first and record raw values rather than a remembered legend.

## Prerequisites

- Reading either database needs the *reading process* to hold Full Disk Access; a bare SSH session usually lacks it,
  and the system DB is additionally SIP-protected. `Operation not permitted` = coverage gap, not "no grants".
- The paths of interest come from the baseline (`skill_ref('macos-methodology', 'host-baseline')`). A lab Mac with the
  tooling's terminal granted FDA is the route when the live host blocks the read.

## Steps

1. **Stream a copy into the pod, query the copy** (live path; nothing is written on the host):

   ```bash
   H=<scoped-mac>      # the in-scope destination, as written in engagement.yaml
   U='Library/Application Support/com.apple.TCC/TCC.db'
   for s in '' -wal -shm; do ssh "$H" "cat \"\$HOME/$U$s\" 2>/dev/null" > "/workspace/evidence/tcc-user.db$s"; done
   ssh "$H" "sudo -n cat '/$U'" > /workspace/evidence/tcc-system.db     # empty/error = coverage gap
   sqlite3 -readonly /workspace/evidence/tcc-user.db 'PRAGMA table_info(access);'
   sqlite3 -readonly -header -column /workspace/evidence/tcc-user.db \
     "SELECT service, client, client_type, auth_value, auth_reason, last_modified FROM access ORDER BY service, client;"
   ```

   The `-wal`/`-shm` siblings carry recent writes; a database copied without them can omit the newest grants. An empty
   file means the read was refused, which is a gap. Offline path: the same `sqlite3 -readonly` on the supplied copy.

2. **Filter to the grants that matter.** Services whose grant lets a client read or drive other things
   (names as the PPPC reference lists them; the table prefixes them `kTCCService`): `SystemPolicyAllFiles` (Full Disk
   Access), `Accessibility`, `ListenEvent` (Input Monitoring), `ScreenCapture`, `AppleEvents` (Automation; the target app
   is in the indirect-object column), `SystemPolicyAppBundles`/App Management, `SystemPolicyAppData` (other apps' containers,
   macOS 14+), `Microphone`, `Camera`. Everything else is context.

3. **For each sensitive grant-holder, answer five questions** — the finding is the answer chain:

   | Question | How (see `skill_ref('macos-methodology', 'code-signing-xpc')`) | Lead when |
   |---|---|---|
   | Is the client identified by a path or bundle id, and where does the file live? | `client_type` column; `ls -ld` the path and parents | the path is user-writable (`~/Applications`, `/usr/local/bin`, `/opt/homebrew/bin` owned by a non-admin) |
   | Does it run with the hardened runtime and library validation? | `codesign -dvvv <path> 2>&1 \| grep -E 'flags|Authority|TeamIdentifier'` | no `runtime` flag, or `disable-library-validation` / `allow-dyld-environment-variables` in its entitlements |
   | Does it load plug-ins, scripts or config from a user-writable place? | `llvm-objdump-19 --macho --private-headers`/`otool -L` for rpaths, app's plug-in/extension directories | search path or plug-in directory writable by the assessed account |
   | Is it an interpreter, shell, terminal or remote-access shim holding the grant? | name/path of the client | `python3`, `node`, `bash`, a terminal emulator or `sshd-keygen-wrapper` has Full Disk Access: every script run through it inherits the grant |
   | Is it an Electron/Chromium host with Node reachable? | `npx @electron/fuses read --app <App.app>` (operator-provisioned Node) | `RunAsNode` enabled, `EnableNodeCliInspectArguments` enabled |

   Shared libraries, frameworks and in-process plug-ins inherit the entitlements of their host executable,
   so a grant-holder that loads foreign code is the unit of analysis. Electron fuse semantics:
   `@electron/fuses`.

4. **Automation grants are delegation grants.** A client allowed to send Apple events to Finder or System Events can
   ask that app to act with *its* rights. Treat `AppleEvents` rows whose target holds a stronger grant as a hypothesis,
   and confirm it only on a lab fixture (step 6).

5. **Compare against MDM policy.** List PPPC payloads with `skill_ref('macos-methodology', 'launchd-mdm')`. Apple's
   reference states a profile cannot grant camera, microphone or `ListenEvent`; it can only deny. A TCC row allowed for
   those services with an MDM-attributed reason is therefore unexplained: record the raw `auth_reason`, do not guess its
   meaning. Where profiles conflict the most restrictive (deny) wins. PPPC services deprecated in favour of the
   declarative `Privacy` key: see `skill_ref('macos-methodology', 'launchd-mdm')`.

6. **Prove inheritance on an owned fixture, never on the grant-holder.** On the lab Mac build a throwaway signed
   executable that reads a protected folder, run it (a) from a context without the grant — expect denial
   (`Operation not permitted`) — and (b) through a process that holds the grant on the lab host. Record both outputs. The
   negative control (a) is what shows the grant, not the lab's permissiveness, made (b) succeed. Register the fixture
   (`record_fixture`) before creating it; clean up with `tccutil reset <Service> <fixture-bundle-id>`
   and remove the binary by its registered path.

## Code a grant-holder runs for you: Spotlight importers

**Assumption:** a protected file is read only by a process holding a grant, and TCC.db lists them all. The
Spotlight workers read everything they index, protected folders included, and hand it to third-party
`.mdimporter` plug-ins, which need no grant of their own and can be installed by the user. What the plug-in
sends out (a log line, a notification by name) carries file contents to a process TCC would refuse.
The log route is fixed in macOS 15.4; on macOS 26, test the notification route.
**Signal:** importers in user directories or app bundles (`Contents/Library/Spotlight`).

```bash
mdimport -L                                                        # importers the system would load
ls -ld ~/Library/Spotlight /Library/Spotlight ~/Library/Spotlight/*.mdimporter 2>/dev/null
```

The inventory is the test on an assessed host. **Proof:** lab Mac, fixture importer and fixture file in a
protected folder, `state-change`, importer removed after; contents appear in a process without the grant.
Installing one shows the user a notification, and a file type that already has an importer usually keeps it.
**Not it:** an importer that emits nothing; a file Spotlight does not index.
**Siblings:** Other plug-ins a privileged process loads.

## Negative controls and false positives

- Terminal, Finder, `Xcode`, backup agents and EDR agents legitimately hold Full Disk Access; list them, do not
  flag them. Flag the *combination* of FDA with an injectable or user-writable host.
- A `denied` row (`auth_value` for denied) is evidence of a user choice, not exposure.
- A stale row for an uninstalled app is hygiene; it is exploitable only if another binary can take the same identity.
- `tccd` decisions are logged: `log show --last 15m --predicate 'subsystem == "com.apple.TCC"' --info 2>&1` after a
  fixture run corroborates the allow/deny the process saw. A log-less result is not a negative.
- From macOS 15.4 Endpoint Security reports TCC changes (`tcc_modify`): ask whether the host's sensor consumes them.

## Evidence and completion

Evidence: the table_info output, the filtered query output, one signature block per sensitive client, the fixture's
two run transcripts. Complete when every sensitive grant-holder has all five answers recorded, and each reported
chain names its proven-or-hypothesis status.

Version caveat: a named TCC bypass applies only where the patch-gap check in
`skill_ref('macos-methodology', 'host-baseline')` says so. A current build does not close the shape: any
grant-holder that runs third-party code over protected data and lets it emit (the importer case above) is
checked on its own.
