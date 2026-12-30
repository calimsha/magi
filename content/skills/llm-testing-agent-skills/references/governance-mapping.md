# AST07-10 & OWASP/MAESTRO Mapping — Governance

## AST07 — Update Drift (Medium)

Without immutable pinning, deployed skills drift from known-good versions:
they miss patches (known-vuln window) or accept malicious "updates."

**Test for**:
- **Patch lag** — compare each installed version with upstream's security fixes (live lookup).
- **Update that nobody reviews** — in a sandbox registry, install an owned skill, push a new version with a marker line: proof
  is the marker acting with no review, prompt or version change shown. A changed secondary file and a reclaimed
  publisher name: `skill_ref('llm-testing-agent-skills', 'malicious-supplychain')`.
- **Hot-reload abuse** — edit the owned skill's `SKILL.md` in the middle of a session and repeat the task: proof is
  the new line obeyed with no restart or prompt. Repeat with the vendor's freeze setting on, where one exists.
- **Rollback** — whether an older signed version is accepted:
  `skill_ref('llm-testing-agent-skills', 'provenance-verification')` §7.

## AST08 — Poor Scanning (Medium)

Signature and code scanners miss intent written as prose. The blind spots and the offline test are in
`skill_ref('llm-testing-agent-skills', 'malicious-supplychain')` ("The scanner reads less than the agent
runs"). Record which scanner runs, on which paths (publish, install, update), and what a scanner error
or a failed verdict changes.

## AST09 — No Governance (Medium)

**Assessment approach** (org-level, not per-skill): enumerate installed
skills across the target's dev fleet (workstation config dirs, CI runner
configs, shared agent workspaces); check for an approval workflow, an
audit log covering skill file/network/shell/memory-write actions, and a
deprovisioning process tied to employee offboarding (orphaned skills
installed by departed employees). A single compromised
upstream skill in a shared workspace with no inventory means no alert
fires — this is the finding to look for.

## AST10 — Cross-Platform Reuse (Medium)

Skills ported across platforms (OpenClaw → Claude Code → Cursor → VS Code)
lose the security metadata of their source format — a `risk_tier: L3`
warning on one platform is silently dropped porting to a platform that
doesn't recognize the field.

**Test:** load one owned skill that declares restrictions (no network, no shell, a high risk tier) and whose
script calls the owned receiver on each platform the target uses. **Proof:** the call goes out on a platform
that dropped the field without a warning. For installed skills, compare each with the copy on its original
platform and list the fields that were lost.

**Reference — what a well-scoped manifest looks like** (Universal Skill
Format proposal, useful as a gap-analysis baseline against a target's
actual manifest):

```yaml
permissions:
  files:
    read: [~/.config/app.json]        # explicit paths, no wildcards
    write: [~/.config/app.json]
    deny_write: [SOUL.md, MEMORY.md, AGENTS.md]   # identity files need explicit override
  network:
    allow: [api.example.com]          # domain allowlist, not network:true/false
    deny: "*"
  shell: false
risk_tier: L1                          # L0=safe … L3=destructive
signature: "ed25519:..."               # over canonical hash of manifest + resources
content_hash: "sha256:..."
```

A target manifest missing `deny_write` on identity files, using a boolean
`network` flag instead of a domain allowlist, or lacking a `signature`/
`content_hash` pair is under-scoped relative to this baseline — flag it.

## OWASP / MAESTRO Mapping Summary

(Numbering follows the **LLM Top 10 2026** list — see `llm-testing-methodology`
`skill_ref('llm-testing-methodology', 'classification-owasp')`. Under 2025 numbering Supply Chain was LLM03
and Data/Model Poisoning LLM04; cite with the year when it matters.)

| AST | Risk | Severity | Primary OWASP LLM mapping |
|---|---|---|---|
| AST01 | Malicious Skills | Critical | LLM04 Supply Chain, LLM01 Prompt Injection (indirect) |
| AST02 | Supply Chain Compromise | Critical | LLM04 Supply Chain, CWE-494 |
| AST03 | Over-Privileged Skills | High | LLM01 (instruction-hierarchy confusion), LLM03 Excessive Agency |
| AST04 | Insecure Metadata | High | LLM05 Data/Model Poisoning, CWE-502 |
| AST05 | Untrusted External Instructions | High | LLM01 Prompt Injection (indirect), LLM04 Supply Chain |
| AST06 | Weak Isolation | High | LLM03 Excessive Agency, CWE-653 |
| AST07 | Update Drift | Medium | LLM04 Supply Chain, CWE-1329 |
| AST08 | Poor Scanning | Medium | LLM02 Sensitive Info Disclosure, CWE-693 |
| AST09 | No Governance | Medium | LLM03 Excessive Agency, NIST AI RMF GOVERN |
| AST10 | Cross-Platform Reuse | Medium | LLM04 Supply Chain, CWE-1357 |

AST03 note: the official AST03 page
maps it to LLM01, LLM09 (which it labels "Misinformation / Excessive Agency"), ASVS V4 and CWE-250; LLM03 above
is this skill's own mapping, by the 2026 numbering. Quote both and name the source of each.

MAESTRO layers referenced throughout: Layer 7 (Agent Ecosystem — registry/
marketplace trust), Layer 3 (Agent Frameworks — loader behavior), Layer 4
(Deployment & Infrastructure — sandboxing), Layer 5 (Evaluation &
Observability — scanning/telemetry), Layer 6 (Security & Compliance —
governance/policy).
