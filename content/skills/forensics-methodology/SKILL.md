---
name: forensics-methodology
description: "Read-only forensic triage of supplied evidence: memory, disk, event logs, pcap, phone backups, suspect samples; provenance first, containment handoff last. Covers evidence intake and chain of custody (sha256, E01 verification, read-only working copies, UTC normalisation), Volatility 3 memory triage, Sleuth Kit and Plaso disk timelines, EVTX and Linux log hunting with Chainsaw, tshark packet-capture triage, static-only analysis of suspect samples (dynamic only in an operator-declared isolated lab), and the IOC/scope/containment handoff package. Use when the target is an image, memory dump, log set, capture or sample to analyse after an incident, or a forensics CTF file; live exploitation is internal-methodology and reversing a challenge binary is binary-methodology."
cwe: []
---

# Forensics Methodology — Read-Only Evidence Triage

The question is always *what happened, when, on which host, as which account, and what is still running*, answered from artifacts nobody altered. **Provenance**: every claim names the artifact (path, record id or offset), the tool and version that read it, and a UTC timestamp, so another analyst reproduces it from the hashes alone.

This skill analyses evidence **already in the pod**. Acquisition from a live system, containment, eradication and recovery are the owner's actions: they are state changes on someone else's systems (`rules/core.md` §2). The worker's output is findings plus a handoff (`references/ir-handoff.md`), never a remediation.

## Client vs lab

| | Client (IR retainer, post-incident review) | Lab / CTF |
|---|---|---|
| Evidence | Client property and possibly legal evidence: read-only, hashes on intake and at close, personal data beyond the ROE stays unread | A challenge file: hashes make the run reproducible, nothing else rides on them |
| Acquisition | The client's IR team's step; hand back the runbook (`references/evidence-intake.md` § Live acquisition) | Not applicable, the file is given |
| Credentials in artifacts | Not extracted. "Was LSASS touched?" is answered from handles, EVTX and malfind, not by dumping secrets | Extraction is usually the objective; values go to `evidence/` files (`rules/core.md` §8) |
| Cracking a protected archive/hash | `crack` gate, the operator's alone, but for a word list the rules of engagement name | Same in every mode, `ctf` included: read strings, metadata and the challenge text first and say so in `tried` |
| Suspect samples | Static only in the pod; no third-party upload without the operator | A challenge binary is `binary-methodology`'s sandboxed run; only a *found-in-the-wild* sample takes `references/malware-isolated-lab.md` |
| Deliverable | IOC + scope-of-compromise + recommendation handoff | `writeup.md` with the artifacts and commands that led to the flag |

## Method

1. **Intake** (`references/evidence-intake.md`). Done when every input has a sha256 line in `evidence/` written by the command that computed it, each source's clock and zone are stated (or marked unknown), and no later command writes beside an input.
2. **Route by artifact** (table below). Verify the tool with `command -v` first; a missing tool is `tool_request` or a hand-back naming it (`rules/core.md` §5), never a hand-written parser for a format a tool already reads.
3. **Prove the parser before trusting silence.** Empty output is a failure until the same command returns a known-positive (a process list with rows, a hunt that fires on a labelled sample, a filter that returns a planted record). Plant or choose the positive first; `skill_ref('lab-methodology', 'category-routes')` has toy fixtures for pcap and disk images.
4. **Triage to a timeline.** Done when each finding row carries artifact + record id/offset + UTC time + tool version, and each claim rests on two independent artifacts or is labelled single-source.
5. **Hand off** (`references/ir-handoff.md`). Done when scope of compromise, IOC table, ATT&CK-mapped TTPs, owner-executed containment recommendations, unknowns and the custody log are written.

An actively running intrusion (a live beacon in the capture's last minutes, a process alive in memory) goes first in the hand-back summary, ahead of the report.

## Rules on every route

- **Absence is not cleanliness.** Logs rotate and get cleared (`1102`/`104`), Shimcache presence is not execution, a capture sees one network segment. State what the artifact can and cannot show.
- **Timestamps stay UTC** from parse to report; convert for display only (`references/evidence-intake.md` § Time provenance).
- **Dumped or carved executables are hostile samples**: hash them, strip the execute bit, never run them in the pod.
- **A parser runs the evidence.** A crafted database, archive or document can execute code through the tool that reads it, above all a tool that shells out to another (`sqlite3`, an extractor). Read suspect data with no credentials and no network beyond what the pod needs, open SQLite with `sqlite3 -safe`, and check the parser's advisories before feeding it a dump.
- **Sigma/YARA hits are leads.** A hunt result becomes a finding only after the underlying record is read.

## Using the references

| Area | Reference |
|---|---|
| Any input, first: hashing, chain of custody, container formats (E01, VMDK, QCOW2), read-only mounting, UTC/clock-skew table, live-acquisition runbook for the owner | `references/evidence-intake.md` |
| A memory image: Volatility 3 symbols, process/network/injection triage, Linux plugins, what not to extract | `references/memory-triage.md` |
| A disk image, deleted files or doubtful file times: Sleuth Kit, MFT timestomp checks, Plaso super-timeline, Windows and Linux artifact tables | `references/disk-timeline.md` |
| `.evtx` files or Linux logs, who logged on and when, a cleared log or a gap: Chainsaw, event-ID pivots by question | `references/evtx-and-logs.md` |
| A `.pcap`, a suspected beacon or a transferred file: tshark triage ladder, object export, TLS keylog, capture-point caveats | `references/pcap-triage.md` |
| A phone backup, filesystem dump or app databases (iOS, Android), above all from a device suspected of compromise or an interested party | `references/mobile-extractions.md` |
| A dumped or carved executable, script or macro document: static-first triage, what counts as an isolated lab, defanging, disclosure | `references/malware-isolated-lab.md` |
| Findings the owner must act on: IOC and scope tables, confidence labels, containment recommendation format | `references/ir-handoff.md` |

## Next steps

IOCs and TTPs become coverage work in `detection-engineering` (`skill_ref('detection-engineering', 'attack-telemetry')`). A sample that is a challenge binary or needs reversing beyond triage is `skill_load('binary-methodology')`. Credential material recovered from artifacts follows the handling standard in `skill_ref('windows-host-methodology', 'windows-cred-stores')` (Offline Artifact Triage). What a stolen cloud token read, or what an AI assistant or hosted model was asked, is in sources that are often off: `skill_ref('detection-engineering', 'cloud-ai-telemetry')`. Cloud audit logs (CloudTrail, Activity Log, GCP audit) are not in this skill: `skill_ref('cloud-aws-methodology', 'security-detection-logging')`, `skill_ref('cloud-azure-methodology', 'security-monitoring-sentinel')`, `skill_ref('cloud-gcp-methodology', 'security-detection-monitoring')`. A forensics CTF file routes through `skill_load('lab-methodology')`.
