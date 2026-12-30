# Atomic Red Team Control Validation — Approved Tests on Designated Hosts

Atomic Red Team (tests in <https://github.com/redcanaryco/atomic-red-team>, runner `Invoke-AtomicRedTeam`) ships small, single-technique tests: one YAML per technique at `atomics/T####[.###]/T####.yaml`. They answer one question: **does this host's telemetry and detection stack see this behaviour?** Not adversary emulation, not a penetration test. Executing atomics may leave a system in an undesirable state: understand what a test does first, have permission, and use a test machine similar to your build with collection/EDR active.

## 1. Preconditions (all of them, or do not execute)

1. The ROE names control validation / purple teaming and the **test hosts** (disposable or snapshot-restorable, sensor installed and reporting). Never a production host, never a host outside scope.
2. The operator approved an explicit **list of tests by `auto_generated_guid`** (GUIDs are stable). Nothing outside the list runs; never `Invoke-AtomicTest All`.
3. The SOC/IR contact knows the window and the test-host names.
4. Gates (`rules/core.md` §2): each execution is a `state-change`; objects a test creates (users, tasks, services, files, run keys) are registered with `record_fixture` before they exist; bulk deletion or irreversible effects are `destructive`; use of a recovered credential is `cred-use`. A denial stands: say in the hand-back what stayed untested.
5. Egress: prerequisite downloads use the internet. A test-host download is a destination the scope check evaluates; do not route around a refusal.

## 2. Tiers (the operator decides; this is the default stance)

| Tier | Tests | Default |
|---|---|---|
| A | Discovery and command-line execution tests that run built-in utilities and persist nothing. Confirm per test with `-ShowDetails`: read-only, no remote targets, no downloads | Eligible after review |
| B | Tests that create then clean up an artefact: scheduled task, run key, local account, service, file drop | Eligible with `state-change`, `record_fixture` per object, and verified cleanup |
| C | Credential dumping (T1003.*), impact (T1485/T1486/T1490/T1561), defence impairment (T1685.*, T1686.*; T1562.* before ATT&CK v19), including log clearing (T1685.005, formerly T1070.001, the id a test may still be filed under), lateral movement over a live network, anything that downloads and executes tooling from the internet | Not without written, test-specific approval from the operator |

One technique ID can span all three tiers: T1033 lists Linux (`users`, `w`, `who`: A), a Windows test writing `computers.txt` and querying a `computer_name` argument (remote-capable; B with the default `localhost`), and a test fetching PowerView with `IEX (IWR 'https://…')` (C).

## 3. Procedure

```powershell
Invoke-AtomicTest T1033 -ShowDetailsBrief                 # numbers and names for the current platform
Invoke-AtomicTest T1033 -TestGuids <approved-guid> -ShowDetails   # read every command, input argument, elevation flag, cleanup_command
Invoke-AtomicTest T1033 -TestGuids <approved-guid> -CheckPrereqs  # read-only check
# -GetPrereqs only after reading each get_prereq_command: it may download and install tooling
$t0 = [DateTime]::UtcNow
Invoke-AtomicTest T1033 -TestGuids <approved-guid> -TimeoutSeconds 30     # default timeout is 120 s
$t1 = [DateTime]::UtcNow
Invoke-AtomicTest T1033 -TestGuids <approved-guid> -Cleanup
```

Order, with a completion criterion at each step:

1. **Match** the test's GUID to the approved list. Done when the GUID, platform and elevation requirement are written in the run record.
2. **Read** the commands and the `cleanup_command`; override input arguments to harmless local values; reject the test if it needs a remote target or a download you cannot account for.
3. **Baseline** the telemetry path: a benign trigger on the host produced its expected record in the SIEM (`references/attack-telemetry.md` § 4).
4. **Execute once** with a short timeout; record `$t0`/`$t1` in UTC and the console output (`| tee`).
5. **Observe** at the destination, host + window: expected event(s) present? rule fired (name, id)? alert routed to the analyst queue? time from `$t0` to alert.
6. **Clean up** with `-Cleanup` for the same GUID, then verify the state reverted (the task, key, user, file is gone) and record each fixture resolved (`rules/core.md` §2).
7. **Record** the verdict row (`references/attack-telemetry.md` § 2): `no-telemetry`, `logged-not-detected`, `detected-not-alerted`, `alerted` or `prevented` with evidence.

Run Linux/macOS atomics from PowerShell Core where the project supports it; the test's `executor` (`sh`, `bash`, `powershell`, `command_prompt`) shows what actually runs.

## 4. Negative control

For each Tier A/B test run one same-shape benign action (an administrator script that resembles it) on the host and confirm the rule's filters hold. A rule that fires on both has no specificity; a rule that fires on neither has no coverage.

## 5. The no-execution alternative (prefer it when the question allows)

If the question is "does the rule work" rather than "does the sensor see it", replay: ingest labelled records (EVTX-ATTACK-SAMPLES, OTRF Security-Datasets) or your own fixtures (`references/fixtures-and-validation.md`) into the lab SIEM. Nothing executes on any host, and the rule, parser and alert route are exercised.

## 6. Out of scope for this skill

Multi-stage adversary emulation, red-team campaigns on production, persistence installation beyond a registered Tier B fixture, and evasion work. Those are scoped offensive engagements: `skill_load('internal-methodology')`, `skill_load('ad-methodology')`.

## Completion

For every approved test: GUID, host, UTC start/stop, console output, telemetry seen (yes/no, where), rule result, alert routing with time-to-alert, cleanup run and verified, fixtures resolved, verdict with evidence; untested approved tests and denied gates listed with the reason.
