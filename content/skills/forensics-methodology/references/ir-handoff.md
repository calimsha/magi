# IR Handoff — Scope, IOCs, Containment Recommendations

The worker finds and documents; the owner contains. Isolating a host, disabling or resetting an account, blocking an indicator, killing a process and wiping are state changes (`destructive` where irreversible) on systems the worker does not own: they are written as recommendations the owner's IR lead executes, never taken. Format guide: NIST SP 800-61.

## 1. Order of delivery

1. **Active intrusion first.** If any artifact shows the actor still present (a beacon in the capture's last minutes, a live process in memory, a logon after the last cleanup), the first line of the hand-back summary says so, with the three actions that stop the spread, before the report exists.
2. Scope of compromise.
3. IOC table.
4. TTPs.
5. Containment and preservation recommendations.
6. Unknowns, then the custody log.

## 2. Scope of compromise

| Field | Content |
|---|---|
| Time window (UTC) | First and last malicious activity, each with its artifact and confidence |
| Hosts | Each with the evidence that implicates it and the evidence that clears it (an absence claim cites the earliest record per channel) |
| Accounts | Used, created, modified; privilege level; where each was seen |
| Data | What was accessed or staged, only as far as artifacts show (no "exfiltrated" without bytes leaving, from the capture or proxy) |
| Entry | Most likely initial access with the supporting artifacts, or "undetermined" |

## 3. IOC table

| Type | Value (defanged in prose; exact value in the evidence file) | First/last seen UTC | Source artifact + record/offset | Confidence |
|---|---|---|---|---|
| sha256 | `<hash>` | | `evidence/…` | confirmed |
| domain / IP / URL | `hxxp://c2[.]example[.]test/x` | | pcap stream N | likely |
| file path / service / task / registry | | | | |
| account / SID | | | | |

Confidence labels: **confirmed** (two independent artifacts), **likely** (one strong artifact, no contradiction), **single-source** (one artifact that could be benign), **`[INFERENCE]`** (derived, say how). Never promote a Sigma hit or a `malfind` region to confirmed without reading the record.

## 4. TTPs

One row per behaviour: ATT&CK technique ID, the evidence row it rests on, and the telemetry that would have caught it earlier. Check IDs against the current version of the matrix and note the version used. The "telemetry that would have caught it" column is the bridge to `skill_ref('detection-engineering', 'attack-telemetry')`.

## 5. Recommendations (owner-executed)

| Action | Target | Why (evidence) | Risk of doing it | Reversal | Urgency |
|---|---|---|---|---|---|
| Isolate network | host-a | active beacon, stream 14 | loses volatile memory if powered off: image memory first | un-isolate | now |
| Disable and rotate | account `svc-x` | 4624 type 3 from the implant host | breaks the service that uses it | re-enable | now |
| Block | indicator list | IOC table rows 3-5 | collateral if shared infrastructure | remove rule | today |
| Preserve | Security/System logs of hosts a, b | retention is shorter than the investigation | none | n/a | now |

State the preservation requests explicitly: logs and images the owner must keep before rotation overwrites them.

## 6. Unknowns and custody

List what the evidence could not answer and which artifact would (a host not imaged, a log channel never collected, a capture point that missed the segment). The custody log is `evidence/intake/*.custody` plus tool versions and the closing `sha256sum -c` result.

## Completion

The hand-back lists scope, IOC table, TTP rows, recommendations with owner/risk/reversal, unknowns and the custody pointers; any active-intrusion statement is in its first line; no row asserts an action the worker took on the client's systems.
