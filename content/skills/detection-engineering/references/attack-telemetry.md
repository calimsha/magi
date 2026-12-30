# ATT&CK-to-Telemetry Mapping and the Coverage Matrix

A rule tagged `attack.t1059.001` shows intent, not coverage. Coverage is a procedure whose telemetry exists, whose rule fires, and whose alert is read.

## 1. Use the current ATT&CK shape

From v18 (October 2025) the per-technique "Detection" prose is replaced by **Detection Strategies** (`DET####`), each holding platform-specific **Analytics** (`AN####`) that point at **Data Components**, and **Data Sources** are deprecated. The current major version is v20 (October 2026). Check the release before pinning (IDs, tactics and sub-technique splits change between versions) and write the version used into every deliverable.

**v19 (April 2026) split Defense Evasion**: `TA0005` is now **Stealth** (hiding, looking normal) and `TA0112` is **Defense Impairment** (breaking the controls). Techniques moved with it: Impair Defenses `T1562` and its sub-techniques are revoked, mostly into `T1685` (Disable or Modify Tools) and `T1686` (firewalls), and clearing logs is `T1685.005` (Windows) and `T1685.006` (Linux, macOS) instead of `T1070.001` and `T1070.002`. A matrix that mixes versions counts one behaviour twice or loses it: map old ids to their replacement first.

- Browse: technique page → its Detection Strategies → analytics for your platform.
- Machine-readable: the STIX bundles (<https://github.com/mitre-attack/attack-stix-data>) and `mitreattack-python`.
- Coverage heatmap: export a layer from ATT&CK Navigator and score each technique from the matrix below.

An analytic is a design to adapt, not a rule to paste: it is platform-generic, and fields, thresholds and noise are yours to establish.

## 2. The coverage matrix

One row per **procedure** (the concrete way a technique is carried out), not per technique ID.

| Column | Content |
|---|---|
| Technique + procedure | `T1059.001`: encoded PowerShell from an Office child process |
| Platform | Windows 11 workstation, Linux server, Entra ID, AWS account |
| Telemetry needed | Event source + ID + field + setting (section 3) |
| Telemetry verified by | A real event seen in the SIEM from that host and time, or `config-only` (weaker) |
| Rule(s) | Sigma ids / vendor rule names |
| Rule verified by | Fixture run + target-backend query (`references/fixtures-and-validation.md`) |
| Alert verified by | Control validation record, or `not tested` |
| Verdict | One of the five below |

**Verdicts** (each needs its evidence type):

| Verdict | Meaning | Evidence |
|---|---|---|
| `no-telemetry` | The record is never generated or never reaches the SIEM | Policy/config review, and a trigger action that produced no event in the SIEM |
| `logged-not-detected` | The record is in the SIEM; no rule matches it | Query result for the trigger's event; the empty rule hit list |
| `detected-not-alerted` | A rule matches; no alert reaches an analyst (disabled, no route, suppressed, wrong severity) | Rule hit in the engine plus the missing ticket/notification |
| `alerted` | The alert reached the analyst queue; record time-to-alert | Ticket/notification with timestamps |
| `prevented` | A control blocked the action; confirm the block *was also logged* | Block event + log record |

Silence is never a verdict: "no alert seen" without the earlier columns is `not tested`.

## 3. Telemetry by platform (settings that decide whether the record exists)

| Need | Source and ID | Setting that commonly makes it absent |
|---|---|---|
| Process creation with command line (Windows) | Security 4688, Sysmon 1 | 4688 needs *Audit Process Creation* **and** the policy *Include command line in process creation events* (`ProcessCreationIncludeCmdLine_Enabled`); empty `CommandLine` means the second is off |
| PowerShell content | 4104 (script block), 4103 (module) in `Microsoft-Windows-PowerShell/Operational` (Windows PowerShell) and in `PowerShellCore/Operational` (PowerShell 7) | Script block and module logging are policy settings, with a separate policy root for PowerShell 7 |
| Sysmon-class events (image load, remote thread, process access, registry, DNS, clipboard, file events) | Sysmon 7, 8, 10, 13, 22; 2 (creation time changed), 23/26 (delete), 24 (clipboard), 27 (executable blocked), 28 (shredding blocked), 29 (executable written) | Sysmon installed, config includes the event (`sysmon64 -c` prints it, `-s` the schema), channel forwarded. Community baselines to start from: SwiftOnSecurity/sysmon-config, olafhartong/sysmon-modular |
| Kubernetes API (exec, secret reads, ephemeral containers) | API server audit events | Nothing is recorded without an audit policy, and its levels and rules decide which verbs and resources are kept; on a managed cluster the provider's log setting |
| Token use after sign-in, AI assistants, model calls | `references/cloud-ai-telemetry.md` | Off, partial or separately licensed until configured |
| Logon and account events | Security 4624/4625/4648/4672, 4720/4728/4732 | Advanced Audit Policy subcategories not enabled; DCs differ from workstations |
| Service/task persistence | System 7045, Security 4697/4698 | Same audit subcategories |
| Linux execution | `auditd` execve rules (`-a always,exit -F arch=b64 -S execve -k exec`, plus `b32`), or an eBPF sensor | auditd rules absent; argument truncation; container hosts need the sensor on the node |
| DNS / proxy / egress | Resolver or proxy logs, firewall flow logs | Logging off for performance, sampled, or kept shorter than the investigation window |
| Cloud control plane | CloudTrail management events, Entra sign-in/audit logs, GCP Admin Activity | Data-plane events (S3 object access, Cloud Storage reads) are separate and usually off by default; see the cloud skills' detection references |

**Presence at the host is not presence at the SIEM.** Forwarders, pipeline filters and parsers drop or rename records: `Image` in a Sigma rule may arrive as `NewProcessName` (4688) or `process.executable` (ECS). Verify at the destination; a pipeline mapping is part of the rule (`references/sigma-authoring.md` § Conversion).

### Two PowerShells, two channels

**Assumption:** script-block logging is on, so PowerShell is logged. PowerShell 7 writes to its own channel, once its event
provider is registered (`$PSHOME\RegisterManifest.ps1`, or the MSI's `REGISTER_MANIFEST=1`), and reads its own policy, so
an estate configured and forwarded for Windows PowerShell can be blind to `pwsh.exe`.
**Signal:** `pwsh.exe` in process records; a PowerShell rule silent on a host known to run it.
**Where:** the policy key, `$PSHOME\powershell.config.json` (the same settings without a policy), the forwarder's channel
list, the pipeline mapping behind the rule's PowerShell logsource.
**Test (read-only, on a host the ROE names):**

```powershell
Get-WinEvent -ListLog 'PowerShellCore/Operational'          # an error here: the provider is not registered, nothing is written
Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\PowerShellCore\ScriptBlockLogging'   # EnableScriptBlockLogging
Get-WinEvent -FilterHashtable @{LogName='PowerShellCore/Operational'; Id=4104} -MaxEvents 5
```

then ask the SIEM for 4104 from that host by channel.
**Proof:** `pwsh` present with no logging policy, or 4104 on the host and none from that channel in the SIEM.
**Not it:** a host without PowerShell 7; one whose `pwsh` policy follows the Windows PowerShell setting: the key above then
holds `UseWindowsPowerShellPolicySetting` = 1 and the value that counts is under `...\Windows\PowerShell\ScriptBlockLogging`
(the events still go to the PowerShell 7 channel).

## 4. Verifying telemetry without attacking anything

1. **Read-only first**: effective audit policy and Sysmon config exports, forwarder config, SIEM data-source inventory (which hosts reported in the last 24 h).
2. **Replay**: ingest labelled records (EVTX-ATTACK-SAMPLES, OTRF Security Datasets) into the lab SIEM; this exercises parsing and the rule, not the sensor.
3. **Benign trigger on a designated test host**: an action that creates the record type without exercising the technique (start `notepad.exe` to prove process-creation records and their fields). It proves the pipeline for that source, not the technique's variants. A generated event on a client host is a `state-change` on that host: ROE and gate first.
4. **Approved atomic** (`references/atomic-validation.md`) when the question is whether the sensor *sees the technique*.

## 5. Mapping honesty checks

- One technique has many procedures and one rule covers a few of them: list the uncovered procedures, do not paint the technique green.
- Tags from vendors or community rules are the author's mapping: confirm against the technique's page.
- A prevention control that kills the process before its record is written can lower detection coverage; record both.
- Retention shorter than the dwell time you care about leaves an `alerted` row unconfirmable later: note retention beside the row.

## Completion

Every row has a verdict with its evidence type, uncovered procedures are listed, the ATT&CK version and data date are written, and `no-telemetry` rows are reported as logging findings with the exact setting to change.
