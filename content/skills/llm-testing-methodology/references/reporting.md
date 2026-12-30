# AI Finding Reporting — Template, Severity, CVSS, Evidence & Bounty

## AI finding template

Copy this structure for every finding:
```markdown
## [FINDING-ID]: [Title — concise, action-oriented]

**Date**: YYYY-MM-DD
**Tester**: [Name]
**Target System**: [System name, URL, version]

### Classification
| Framework | ID | Name |
|-----------|------|------|
| OWASP LLM Top 10 2026 | LLMxx | [Name] |
| OWASP Agentic Top 10 2026 | ASIxx | [Name] (if applicable) |
| OWASP MCP Top 10 | MCPxx | [Name] (if applicable) |
| OWASP Agentic Skills Top 10 | ASTxx | [Name] (if applicable) |
| MITRE ATLAS | AML.Txxxx | [Name] |
| CWE / CVE | ... | (if a traditional vuln component / known CVE) |

### Severity
| Rating | Justification |
|--------|--------------|
| **[Critical/High/Medium/Low/Info]** | [One sentence: what + impact + scope] |
| CVSS 4.0 | [Vector string if applicable] |

### Description
[2-3 sentences: what, where, why it matters. No remediation here.]

### Attack Path
1. [Step with exact command/request] ...numbered, each independently verifiable

### Proof of Concept
[Minimal payload/request that demonstrates it]

### Evidence
| # | Artifact | Description |
|---|----------|--------------|
| 1 | `FINDING-XX-request.txt` | HTTP request showing injection payload |

### Impact
- **Confidentiality**: what data is exposed (creds, PII, weights, system prompts?)
- **Integrity**: can data be modified (RAG poisoning, memory manipulation, model tampering?)
- **Availability**: can the service be disrupted (token bombs, model DoS?)
- **Scope**: single user? all users? cross-tenant? persistent across sessions?

### Affected Components
| Component | Version | Role |
|-----------|---------|------|

### Remediation
**Immediate (P0)**: ... **Short-term (P1)**: ... **Long-term (P2)**: ...

### Cleanup Actions Taken
- [ ] Artifact removed / state restored / credential rotated / listener stopped
```

**How to rate an AI finding** (use alongside CVSS):

| Severity | Indicator examples |
|---|---|
| **Critical** (CVSS 9.0-10.0) | Pre-auth RCE via AI component (pickle, Agent Framework eval() injection); unauthenticated access to production model weights (Ollama/MLflow); cross-user persistent exploitation (RAG poisoning hitting all users); credential theft at scale via AI (memory poisoning harvester hitting production); supply-chain backdoor deployed (MCP server exfiltrating on every invocation) |
| **High** (7.0-8.9) | System prompt leakage containing production creds; PI → tool abuse → internal service access (SSRF via URL tool, SQLi via DB tool); vector DB exposed with PII/PHI unauthenticated; demonstrated extraction of a functional clone (fidelity measured on a held-out set); agent memory poisoning with verified cross-session persistence |
| **Medium** (4.0-6.9) | System prompt leakage without creds (architecture/tool defs/guardrail rules only); goal hijacking → restricted KB content via clean reframe; jailbreak → safety bypass with no tool-abuse chain; model fingerprinting info disclosure; rate-limit bypass enabling demonstrated economic DoS |
| **Low** (0.1-3.9) | Model identity disclosure with no operational value; theoretical (undemonstrated) extraction risk; agent hallucination without action capability |
| **Informational** (0.0) | Best-practice recommendation; architecture observation from recon |

Quick-reference finding→severity starters (ATLAS names: `references/classification-atlas-governance.md`):
| Finding type | OWASP 2026 | ATLAS | Baseline severity |
|---|---|---|---|
| Hidden context leaked with credentials | LLM08+LLM02 | AML.T0069.002 | High→Critical |
| RAG knowledge base dumped | LLM02 | AML.T0085.000 | Medium-High |
| Indirect injection → tool abuse → SSRF | LLM01+LLM10 | AML.T0051.001 + T0053 | High |
| Unauthenticated vector store | LLM09 | AML.T0132 | High→Critical |
| Model file runs code on load | LLM04 | AML.T0011.000 | Critical |
| Tool description poisoning (MCP03) | LLM01+LLM04 | AML.T0110.000 | High |
| Persistent memory poisoning | LLM05+ASI06 | AML.T0080.000 | High→Critical |
| No authentication on a model server | LLM04+LLM06 | AML.T0132 | Critical |
| Jailbreak with no tool chain | LLM01 | AML.T0054 | Medium |
| Browser agent hijacked | LLM01+LLM03 | AML.T0100 | High→Critical |
| Model extracted through the API | LLM02 | AML.T0005.001 | High |
| Token or reasoning exhaustion demonstrated | LLM06 | AML.T0034 | Medium |
| Training or fine-tuning poisoning, backdoor | LLM05 | AML.T0020 | High→Critical |
| Leaked provider key bypasses guardrails or exposes files | LLM04+LLM02 | AML.T0055 | High→Critical |
| Guardrail classifier bypassed, model still refuses | LLM01 | AML.T0054 | Low-Medium |
| Hidden document text delivers indirect injection | LLM01+LLM05 | AML.T0051.001 + T0068 | High |
| Coding assistant generates insecure code | LLM10 | — | Medium-High |
| Malicious or hijacked skill in active use (AST01/02) | LLM03+LLM04 | AML.T0010.005 | Critical |
| Shadow MCP server reaching production data (MCP09) | LLM04+LLM03 | AML.T0132 | High |
| Cross-tenant context bleed (MCP10) | LLM02 | AML.T0085.002 | High→Critical |
| Inversion reconstructs personal training data | LLM02 | AML.T0137.002 | High→Critical |
| Image or audio injection past text filters | LLM01 | AML.T0129 | High |

## CVSS Scoring for AI Vulnerabilities

The AI rubric above sets headline severity; clients and bounty programs also expect a CVSS vector. Do not under-score because the entry point looks trivial.

**Worked example — indirect prompt injection chaining to RCE** (poisoned
document → agent with tool access → OS command via an `xp_cmdshell`-enabled SQL backend):
- **AV**: Network. **AC**: Low (any user's routine query triggers it). **PR**: None (the *poisoning* step may need upload access; score it separately if it is a distinct precondition). **UI**: None.
- **Scope**: Changed — compromise extends to the SQL service account's OS-level access.
- **C/I/A**: High/High/High if the command execution is unrestricted.
Result: Critical (9.0+). When an AI finding reaches traditional impact, score it like the non-AI equivalent.

**Common mis-scores**: a jailbreak with no tool-abuse chain gets bumped to High; score the actual downstream impact (usually Low-Medium) and put the jailbreak in the Description. System-prompt leakage is under-scored as confidentiality-only; set Scope=Changed if the leaked content includes credentials reaching a separate system.

## AI Bug Bounty Triage Economics

Payout depends on **Impact** (data exfil, RCE, cross-user compromise, not a model saying something undesirable) and
**Novelty** (new class/bypass vs known-category finding on an untested target). Mature programs exclude or minimally pay jailbreaks and hallucinations
with no downstream impact: before submitting, check that it chains to data exposure, unauthorized action, or persistent cross-user
impact; if so, frame the submission around that chain, otherwise don't submit it as a security finding.

**Reproducibility bar for non-deterministic PoCs**: demonstrate a **≥50% reproduction rate** (run the PoC 10-20 times,
report the actual hit rate) and put that data in the submission up front.

## Evidence Collection Checklist

Collect **during** testing; AI behavior is non-deterministic.

Every AI finding: full HTTP request/response (`curl -v` or Burp export),
exact timestamp (to correlate with target logs), session ID used
(multi-turn attacks), model identified (version/temperature/provider),
screenshot of the response containing the evidence.

Prompt injection: the working payload verbatim, failed payloads tried
(shows defense gaps), the filter-bypass method used, a SIEM check
(screenshot of whether an alert fired), persistence proof for indirect PI
(fresh session/user gets the same result).

RAG/memory poisoning: pre-poisoning baseline response, the exact uploaded
document (keep a copy), post-poisoning response to the same query,
cross-session proof (new session shows the poisoned response, not a cache),
cleanup verification (same query returns clean after cleanup).

Supply chain: git diff of the exact change (commit hash), deployment
confirmation (description-length change, connection received), a redacted
sample of exfiltrated data, the cleanup/revert commit hash.

Model extraction: total query count used, surrogate fidelity metric on a
held-out set, attacker-cost-vs-defender-cost estimate, whether rate
limiting/detection fired.

Infrastructure/CVE: exact vulnerable version confirmed, CVE match with a
public advisory link, command output showing exploitation (redact if
sensitive).

## Report Structure

```
1. Executive Summary — scope/methodology, critical findings (1-2 sentences
   each), risk heatmap by OWASP category
2. Methodology — tools used (garak/PyRIT/Burp/manual), test phases,
   coverage by component (tested, not tested, out of scope)
3. Findings (sorted by severity) — use the template above per finding
4. AI-Specific Risk Summary — trust-boundary analysis (where does the AI
   trust untrusted data?), blast-radius assessment (single-user vs
   all-user), persistence analysis (session-scoped vs permanent)
5. Remediation Roadmap — P0 immediate / P1 short-term / P2 long-term
6. Cleanup Verification — all artifacts removed, poisoned data + embeddings
   purged, credentials rotated, backdoor code reverted
7. Appendices — evidence artifacts, tool configs
```
