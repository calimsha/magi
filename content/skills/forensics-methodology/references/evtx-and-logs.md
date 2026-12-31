# EVTX and Log Triage — Chainsaw, Event-ID Pivots

Logs give the *who and when*: authentications, process starts, service/task creation, tampering. Prerequisite: logs are hashed and their zone known (`references/evidence-intake.md`); do not parse the EVTX binary format by hand (`rules/core.md` §5). `command -v chainsaw`; its mappings and own rules are under `/opt/tools/chainsaw/`.

## 1. Ladder

```bash
chainsaw analyse evtx logs/                       # per-channel record counts, Event-ID frequency: what the log set contains
chainsaw analyse gaps logs/ --json -o evidence/evtx/gaps.json   # RecordID holes and long quiet windows (>=30 min default): selective deletion
chainsaw hunt logs/ -s sigma/rules --mapping /opt/tools/chainsaw/mappings/sigma-event-logs-all.yml --level high --level critical --json -o evidence/evtx/hunt.json
chainsaw hunt logs/ -r /opt/tools/chainsaw/rules/ --csv -o evidence/evtx/chainsaw-rules       # Chainsaw's own rules (log clearing, new users, RDP/service logons, AV alerts); --csv writes one file per group into that directory
chainsaw search -t 'Event.System.EventID: =4624' logs/ --timestamp Event.System.TimeCreated --from 2026-12-02T08:00:00 --to 2026-12-02T10:00:00 --json   # pivot by field and window (--from/--to need --timestamp)
chainsaw search -i 'psexesvc' logs/                # case-insensitive keyword across every record
chainsaw hunt logs/ -r /opt/tools/chainsaw/rules/ -s sigma/rules --mapping /opt/tools/chainsaw/mappings/sigma-event-logs-all.yml --timezone UTC --jsonl -o evidence/evtx/timeline.jsonl   # every detection, both rule sets, UTC: sort by timestamp for a timeline
```

Sigma rules come from the SigmaHQ repository staged by the operator (<https://github.com/SigmaHQ/sigma>); Chainsaw v2 does not vendor them (release archives ship a copy). Hunt the native `.evtx`: JSON and XML exports loaded with `--load-unknown` returned no Sigma detections.

**Hits are leads.** Restrict to rules that earn trust (`--level high --level critical`), then open the underlying record. Chainsaw's `--status` takes only `stable` or `experimental` and treats a Sigma `test` rule as experimental, so `--status stable` drops `test` rules. `experimental` and `medium` rules are for pivoting, not for findings.

**Known-positive first.** Before reading silence, run the same hunt on a labelled sample for a technique you expect: the EVTX-ATTACK-SAMPLES corpus (<https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES>) holds one file per technique, and `chainsaw hunt <dir> -r /opt/tools/chainsaw/rules/` on `Defense Evasion/DE_104_system_log_cleared.evtx` reports *System Logs Cleared* (event 104). If the pod has no corpus, a lab host's own log after a known benign action is the positive.

## 2. Event IDs by question

| Question | Channel and ID | Read it as |
|---|---|---|
| Who logged on, how | Security 4624 (`LogonType` 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 8 network-cleartext, 9 new-credentials, 10 RDP, 11 cached), 4625 failed (`SubStatus` 0xC000006A bad password, 0xC0000064 no such user), 4634/4647 logoff | Type 3 bursts from one source = spray/lateral; type 9 with `runas /netonly`-style use; 4625 then 4624 for the same account = success after guessing |
| Explicit or special rights | 4648 (explicit credentials), 4672 (special privileges assigned) | 4672 on a non-admin account right after a 4624 |
| Kerberos/NTLM at the DC | 4768 TGT, 4769 TGS (`TicketEncryptionType` 0x17 RC4 plus a user SPN = roasting candidate), 4771 pre-auth failed, 4776 NTLM validation | Volume per source and account |
| Process starts | Security 4688 (+4689), Sysmon 1 | `CommandLine` is empty in 4688 unless the *Include command line* audit policy is on: an empty field is a telemetry gap, not benign |
| Services and tasks | System 7045 / Security 4697 (service installed), Security 4698/4699/4702 (task created/deleted/updated), TaskScheduler Operational 106/200/201 | A service whose `ImagePath` is a command line or user-writable path |
| Accounts and groups | 4720 created, 4722 enabled, 4724 reset attempt, 4738 changed, 4728/4732/4756 added to global/local/universal group | Creator vs target; time vs the logon that preceded it |
| Tampering | Security 1102 (audit log cleared), System 104 (a log cleared), 4719 (audit policy changed), `Microsoft-Windows-Windows Defender` 5001/5007 (real-time protection off / config changed) | Who and when; then `analyse gaps` for what is missing |
| PowerShell | `Microsoft-Windows-PowerShell/Operational` 4104 (script block), 4103 (module); `Windows PowerShell` 400/403 (engine start/stop); PowerShell 7 writes 4104/4103 to `PowerShellCore/Operational` | 4104 holds the decoded script even when the command line was encoded. Collect both channels: no script block in the first says nothing about `pwsh.exe` |
| Remote access | `TerminalServices-RemoteConnectionManager/Operational` 1149; `TerminalServices-LocalSessionManager/Operational` 21/22/23/24/25; `WMI-Activity/Operational` 5857/5860/5861; Security 5140/5145 (share access) | 1149 is NLA success *before* the logon completes |
| Passkey sign-ins (Windows 11) | `Microsoft-Windows-WebAuthN/Operational` 1103 (request, with the site), 2106 (response) | 2106 can hold the whole response, a credential inside the evidence: `skill_ref('web-auth', 'passkeys-webauthn')` § "A passkey login response" |
| Sysmon (if deployed) | 3 network, 7 image load, 8 remote thread, 10 process access (target `lsass.exe`), 11 file create, 13 registry value set, 22 DNS, 23/26 file delete (23 also keeps the file, by default in `C:\Sysmon`: collect it), 24 clipboard change, 27/28 executable or shredding blocked, 29 executable written | Presence of the channel is itself a coverage fact; an ID the config leaves out was never written |

## 3. Linux and application logs

`journalctl --file <path> --utc -o short-iso --since ... --until ...`; text logs with `grep -E 'Accepted|Failed|Invalid user|sudo:|session opened|COMMAND='`; `ausearch -if audit.log -i` when auditd was on (not in the image: operator-provisioned; absent: `grep` on `type=` and `msg=audit(`). Web access logs: group by source IP, user agent and status around the incident window, then look for the one request that returns a different size. Cloud audit logs belong to the cloud skills (see the spine).

**Containers and Kubernetes.** A container's output sits on its node: `/var/log/pods/<ns>_<pod>_<uid>/<container>/N.log`
(symlinked from `/var/log/containers/`), rotated, and removed with the pod, so only a node-level collector's copy
outlives a deleted pod. What the runtime still holds is read with `crictl ps -a`, `crictl inspect <id>` and
`crictl logs <id>`, on the live node; on an image, a container's writable layer is under the runtime's snapshot
directory (`/var/lib/containerd`, also for Docker Engine 29 and later on a fresh install; `/var/lib/docker/overlay2` for
older ones). Who exec'd into or changed a pod is in the API server's audit log, not on the node, and only where an audit
policy kept it (a command run straight through the kubelet's port is not there); an added debug container shows as a
change to the pod's `ephemeralcontainers` subresource. Reading a client's node or exporting its audit log is the owner's step: ask for both before rotation, and
show one known event of the same kind before reading an absence.

## 4. Limits

- Windows logs are bounded by size: a 20 MB Security log on a busy DC may hold hours. State the earliest record per channel next to every "not seen".
- A cleared log is evidence of the clearing, not of nothing: 1102/104 time, account and the next record's id bound the missing interval.
- Sigma `logsource` abstractions assume the audit policy exists; if 4688 or Sysmon 1 was never collected, the rule *cannot* fire, which is a coverage finding (`skill_ref('detection-engineering', 'attack-telemetry')`).

## Completion

`analyse evtx` and `analyse gaps` outputs are in `evidence/`; the hunt's rule set, level filter and tool versions are named; each finding quotes the record id, channel, UTC time and account; the earliest record per channel bounds every absence claim.
