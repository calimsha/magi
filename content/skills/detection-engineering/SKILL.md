---
name: detection-engineering
description: "Detection engineering: which log shows a behaviour (Sysmon, Graph activity, Copilot and model-call audit), and Sigma and YARA rules proved on fixtures. Covers ATT&CK coverage matrices with verdicts (no-telemetry, logged-not-detected, detected-not-alerted, alerted, prevented), Sigma 2.x and YARA-X authoring, fixture-driven regression with a mutation check, and approved Atomic Red Team control validation on designated test hosts. Use when asked to write, tune or test a detection, assess logging/SIEM/EDR coverage against ATT&CK, or run a purple-team control check; incident analysis is forensics-methodology, and attacking the target is the offensive skills."
cwe: [CWE-778]
---

# Detection Engineering — Telemetry, Rules, Fixtures, Control Validation

A detection is a claim: *this behaviour produces this record, and this rule turns the record into an alert an analyst sees*. Each link is tested separately. The test order runs cheapest and safest first: **fixtures** (no host touched) → **telemetry check** (does the sensor see it) → **control validation** (does the alert reach a human), the last only on hosts the engagement names.

## Client vs lab

| | Client (control validation, purple team) | Lab / own range |
|---|---|---|
| Rule logic | Tested offline on fixtures; client logs stay in the pod | Same |
| Telemetry check | Read-only config and SIEM queries first; any event generation on a client host is a `state-change` on a host the ROE names | Generate freely on the range |
| Atomic tests | Only technique/test GUIDs the operator approved, on named disposable test hosts, with the SOC told the window (`references/atomic-validation.md`) | Same list discipline; broader list is the operator's call |
| Production adversary emulation | Out of this skill: a scoped red/purple engagement through `internal-methodology` / `ad-methodology` | Out of this skill |
| Deliverable | Coverage matrix + rule files + fixtures + tuning notes | Same |

A test that writes to a target asks for `state-change`; what it creates is registered with `record_fixture` first (`rules/core.md` §2).

## Method

1. **Frame the behaviour** as a procedure, not a technique family: "`whoami /priv` run by a user shell", not "T1033". Pin the ATT&CK version used (`references/attack-telemetry.md`).
2. **Telemetry first.** Name the event source, ID/field and audit setting the behaviour needs; verdict `no-telemetry` stops the rule work and becomes a logging finding. Done when each row of the coverage matrix cites how presence was verified (an ingested event, not a policy screenshot).
3. **Author** the rule: Sigma for event/log records (`references/sigma-authoring.md`), YARA for file or memory content (`references/yara-authoring.md`). Done when the file passes the spec check (`sigma check`, `yara`/`yr` compile with warnings as errors) and carries id, status, level, tags, falsepositives.
4. **Prove on fixtures** (`references/fixtures-and-validation.md`). Done when: every procedure variant has a positive that fires; three negatives stay silent (plain benign, lookalike, filtered); a deliberately weakened rule turns a fixture red; a baseline corpus run has an agreed false-positive count.
5. **Control validation** (`references/atomic-validation.md`) only if the ROE asks for it. Done when each approved test has UTC start/stop, telemetry seen, rule fired, alert routed with time-to-alert, cleanup run and verified, and the verdict.
6. **Report** the matrix with verdicts, rule and fixture files, and what stayed unproven.

## Using the references

| Area | Reference |
|---|---|
| Is the behaviour recorded at all, or a rule silent on a host known to run it: telemetry settings by platform (PowerShell 7, Sysmon, Kubernetes), coverage matrix, verdict vocabulary, ATT&CK v18+ objects | `references/attack-telemetry.md` |
| Graph activity logs, Copilot/AI-application audit, model invocation logging: open when the behaviour is token use after sign-in, an AI assistant reading data, or calls to a hosted model | `references/cloud-ai-telemetry.md` |
| An event or log record to match: Sigma spec 2.1.0 fields, detection logic, modifiers, conversion with sigma-cli/pySigma, common authoring errors | `references/sigma-authoring.md` |
| File or memory content to match: YARA and YARA-X strings and modifiers, PE conditions, performance, safe fixtures, CLI | `references/yara-authoring.md` |
| A rule written and not yet proven, or too noisy: positive/negative fixtures, harnesses (pySigma+SQLite, Chainsaw on EVTX, YARA), mutation check, FP baseline | `references/fixtures-and-validation.md` |
| The ROE names test hosts for control validation: Atomic Red Team tiers, prerequisites, ordered procedure, cleanup, replay as the no-execution alternative | `references/atomic-validation.md` |

## Next steps

Evidence of what an adversary actually did (the source of IOCs and TTPs) comes from `forensics-methodology`; its handoff table feeds step 1. Cloud control planes have their own detection references: `skill_ref('cloud-aws-methodology', 'security-detection-logging')`, `skill_ref('cloud-azure-methodology', 'security-monitoring-sentinel')`, `skill_ref('cloud-gcp-methodology', 'security-detection-monitoring')`. What an offensive operator sees from the other side (Sysmon events their actions create): `skill_ref('windows-host-methodology', 'windows-evasion')`. Malware samples that seed YARA strings are analysed under `skill_ref('forensics-methodology', 'malware-isolated-lab')`.
