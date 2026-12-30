# macOS Code Signing, Entitlements, Dylib Injection and XPC Helpers

Operator-provisioned tools used here: check `command -v rcodesign`, `command -v llvm-objdump-19`, `command -v plistutil`, `command -v clang` (lab Mac).
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `macos-methodology`. Signature and entitlement inventory is read-only. Loading code into a process or
messaging a privileged helper changes what runs with that process's rights: proof runs on an owned fixture on the lab
Mac, and against a non-fixture binary only as a gated `state-change` the ROE allows.

## Prerequisites

- Live path: the target app/helper path on the Mac (`/Applications/<App>.app`, `/Library/PrivilegedHelperTools/<helper>`).
- Offline path: the bundle copied under `/workspace`. In the pod, entitlements and signatures come from `rcodesign print-signature-info <path>` (the
  `apple-codesign` CLI, operator-provisioned) and `rcodesign extract <subcommand> <path>`; it is not equivalent to
  Apple's tooling, so offline results are *inventory*, never "signature valid".
  Without it, glue only: `strings -a <macho> | sed -n '/<?xml/,/<\/plist>/p'` prints embedded XML plists, entitlements
  included, from the code-signature blob.

## Signature and entitlement inventory

```bash
codesign -dvvv "/Applications/X.app" 2>&1 | grep -E 'Identifier|Format|flags|Authority|TeamIdentifier|Timestamp|Signature'
codesign -d --entitlements :- "/Applications/X.app" 2>&1        # entitlements as XML plist on stdout
codesign -d -r- "/Applications/X.app" 2>&1                      # designated requirement
codesign --verify --deep --strict -vv "/Applications/X.app" 2>&1
spctl --assess --type execute -vv "/Applications/X.app" 2>&1    # Gatekeeper's verdict; read-only
```

Read: `flags=0x10000(runtime)` = hardened runtime on; `Signature=adhoc` = no identity; the `Authority` chain; whether
the Team ID matches the vendor the operator expects.

**Entitlement risk table**:

| Entitlement / state | Effect | Matters when |
|---|---|---|
| no `runtime` flag (no hardened runtime) | dyld environment variables and unsigned plug-in loading are not restricted | the binary holds a TCC grant, a keychain access group, or runs as root |
| `com.apple.security.cs.disable-library-validation` | process may load libraries/plug-ins not signed by Apple or its own Team ID | combined with a writable load path |
| `com.apple.security.cs.allow-dyld-environment-variables` | `DYLD_*` variables are honoured (Apple: can be used to inject code) | the attacker controls the launch environment (launchd plist, wrapper, parent process) |
| `com.apple.security.cs.allow-unsigned-executable-memory`, `…allow-jit` | writable+executable memory permitted | a memory-corruption bug exists (`skill_load('binary-methodology')`) |
| `com.apple.security.cs.debugger` / `com.apple.security.get-task-allow` | debugger/attach permitted (the second is what debug builds carry) | present on a shipped release build |
| absent `com.apple.security.app-sandbox` | process is unsandboxed | the app parses untrusted content |
| `com.apple.security.automation.apple-events` | may send Apple events (still needs TCC Automation consent) | see `skill_ref('macos-methodology', 'tcc-privacy')` |

In-process plug-ins and frameworks inherit the host's entitlements: one injectable host turns every entitlement and
TCC grant of that host into the attacker's.

## Proving the injection claim on a fixture (lab Mac)

The claim "this binary is injectable via `DYLD_INSERT_LIBRARIES`" is a runtime behaviour, so verify the *mechanism* on
fixtures you build, then apply the signature facts you read from the target. Register the three fixtures
(`record_fixture`: the work directory and its marker file) before creating them.

```bash
mkdir -p /tmp/fx && cd /tmp/fx
printf '#include <stdio.h>\n__attribute__((constructor)) static void m(void){FILE*f=fopen("/tmp/fx/marker","w");if(f){fputs("loaded\\n",f);fclose(f);}}\n' > inj.c
printf '#include <stdio.h>\nint main(void){puts("ok");return 0;}\n' > victim.c
clang -dynamiclib inj.c -o inj.dylib && codesign -s - inj.dylib            # ad-hoc signed library
clang victim.c -o v_plain    && codesign -s - v_plain                       # no hardened runtime
clang victim.c -o v_hard     && codesign -s - --options runtime v_hard      # hardened runtime
for v in v_plain v_hard; do rm -f marker; DYLD_INSERT_LIBRARIES=$PWD/inj.dylib ./$v; echo "$v marker: $(ls marker 2>&1)"; done
```

Expected: `v_plain` loads the library (marker present); `v_hard` ignores the variable (no marker). Record what the lab
Mac *actually* shows with `sw_vers`: Apple silicon and later releases tighten library loading (all code must carry at
least an ad-hoc signature, hence the `codesign` on the dylib). The negative control is `v_hard`; a result that
contradicts the expectation is itself the finding about that macOS build.
Cleanup: `rm -r /tmp/fx` after dry-running `ls /tmp/fx` (it holds only the fixture files built above), read back that
it is gone, `record_cleanup`.

## Dylib hijacking: the search path, no `DYLD_*`

**Assumption:** the hardened runtime ended dylib injection. It restricts foreign signers, and only where
library validation stays on; `dyld` still takes the first file that matches along a binary's `LC_RPATH`
list, or an absent weak dependency. **Signal:** a grant-holder or root helper without `runtime` or with
`disable-library-validation`, linking through `@rpath`.

```bash
otool -L <binary> | grep -E '@rpath|@executable_path|@loader_path|weak'
otool -l <binary> | grep -A3 -E 'LC_RPATH|LC_LOAD_WEAK_DYLIB'     # pod: llvm-objdump-19 --macho --private-headers
ls -ld <each rpath directory, in order>
```

**Proof:** a writable directory searched *before* the one holding the library (or the library is missing),
then on the lab Mac a fixture dylib there leaves a marker. **Not it:** library validation on (a foreign
dylib is refused); a directory only root can write.

## XPC services and privileged helpers

1. **Inventory (read-only).**
   ```bash
   ls -l /Library/PrivilegedHelperTools /Library/LaunchDaemons 2>&1
   for p in /Library/LaunchDaemons/*.plist; do plutil -p "$p" | grep -E 'Label|MachServices|Program|UserName' ; done
   launchctl print system/<label> 2>&1                    # state, program, endpoints
   strings -a /Library/PrivilegedHelperTools/<helper> | sed -n '/<?xml/,/<\/plist>/p'   # embedded Info/launchd plists
   ```
   A helper installed by `SMJobBless` embeds an Info.plist with `SMAuthorizedClients` (requirement strings for callers)
   and its app carries `SMPrivilegedExecutables`. `SMJobBless` is deprecated in favour of `SMAppService` (macOS 13+):
   both forms appear on one host.
2. **Is the caller validated?** The helper-side API is `NSXPCListener.setConnectionCodeSigningRequirement(_:)`
   and `NSXPCConnection.setCodeSigningRequirement(_:)`, both macOS 13+. A helper that
   predates them validates in its own code; read that code (`skill_load('binary-methodology')`,
   `skill_ref('binary-methodology', 'static-analysis')`; Objective-C metadata via
   `llvm-objdump-19 --macho --objc-meta-data`). Questions per helper:

   | Check | Weak when |
   |---|---|
   | Requirement string | only `identifier "com.vendor.app"`, with no `anchor apple generic` and Team ID (`certificate leaf[subject.OU] = "<TEAM>"`): any process that signs itself with that identifier passes |
   | Identity of the caller | taken from the PID (`processIdentifier`) — PIDs are reused; bind to the audit token (`SecCodeCopyGuestWithAttributes` takes it as an attribute) |
   | Authorization | the helper acts as root on a path/argument from the caller without an `AuthorizationCopyRights` check or a root-owned allowlist |
   | Method surface | exposed protocol methods that take file paths, command strings or plist data |
3. **Do not message the helper.** Which methods exist and what they accept is review output. A working exploit needs a
   lab Mac with the vendor software installed under a test account (fixture, `state-change`), the transcript as
   evidence, and a statement of the precondition (local user, any process, specific signer).
4. **Negative controls.** A helper with a full requirement string, audit-token identity and no path-taking methods is a
   clean result: record it. An Apple platform helper is out of scope for this check.

## Leaving the App Sandbox

For an app meant to be confined (a sandboxed app holding a grant, or one parsing untrusted files): the
question is what outside the sandbox acts for it. Proofs use your own sandboxed fixture app on the lab Mac.

**Services the profile does not list.** *Assumption:* a sandboxed process reaches only the Mach services
its profile names. XPC services of type `Application` inside system or bundled frameworks register into
the *calling app's* own domain as soon as the framework is loaded, and many accept any caller.
```bash
find /System/Library/{Frameworks,PrivateFrameworks} <App.app> -name '*.xpc' 2>/dev/null
plutil -p <svc>.xpc/Contents/Info.plist | grep -E 'ServiceType|ServiceName'
```
*Proof:* the fixture calls a method and a file appears outside its container. *Not it:* a service whose
`shouldAcceptNewConnection` checks an entitlement or signer.

**Drops that lose quarantine.** *Assumption:* what a sandboxed app writes cannot run free: it is marked
`com.apple.quarantine`, and it cannot remove the mark. LaunchServices (`open`) starts apps outside the
caller's sandbox, so any route that yields an unmarked app or script (a volume or filesystem without
extended attributes, a helper that copies or unpacks for the app) escapes. *Test:* have the fixture
create the file by each route and read `xattr -p com.apple.quarantine <file>`. *Proof:* an unmarked
fixture app opens unsandboxed. *Not it:* a marked file that Gatekeeper then assesses.
*Siblings:* environment or preference files a non-sandboxed program reads from where the app can write.

## Evidence and completion

Evidence: per-binary signature block, entitlement XML, requirement strings, helper plists, and for each injection or
XPC claim either the fixture transcript with negative control or the code-review reference marked "not exercised".
Complete when every binary the TCC/launchd branches flagged has a signature+entitlement record and each helper has its
four checks answered.
