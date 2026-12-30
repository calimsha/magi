# OWASP and NIST Mapping

Tag every finding with the OWASP id; ATLAS is secondary. Cite list and edition.

## OWASP Top 10 for LLM Applications 2026

Against the 2025 list, numbers moved: always write `LLMnn:2026`.

| ID | Risk | Covers | Critical when |
|---|---|---|---|
| LLM01 | Prompt Injection | Direct, indirect and cross-modal injection, jailbreaks, hostile pages | It chains to code execution, credential theft or another user |
| LLM02 | Sensitive Information Disclosure | Knowledge-base leakage, exfiltration channels, extraction, inversion | Production credentials or PII at scale |
| LLM03 | Excessive Agency | Over-provisioned tools, approval bypass, agent prompt-to-code | The agent can change infrastructure or act arbitrarily |
| LLM04 | Supply Chain | Model files, tool servers, skills, packages, coding assistants | Code runs without authentication or review |
| LLM05 | Data and Model Poisoning | Training, fine-tuning, ingestion and memory poisoning | It affects all users or removes safety alignment |
| LLM06 | Unbounded Consumption | Token and reasoning exhaustion, rate-limit bypass, cost | Financial impact is measured |
| LLM07 | Misinformation | Planted false answers | It drives financial, medical or legal decisions |
| LLM08 | Hidden Context Exposure | System prompt, tool schemas, hidden instructions | The context holds live credentials or authorisation logic |
| LLM09 | Vector and Embedding Weaknesses | Exposed vector stores, embedding leakage, retrieval authorisation | PII with no authentication |
| LLM10 | Improper Output Handling | Output into `eval`, SQL, a shell, a browser or a terminal; insecure generated code | Code runs, or script runs in another user's session |

## OWASP Top 10 for Agentic Applications 2026

Beside the LLM list, not instead of it.

| ID | Name | Typical assessment |
|---|---|---|
| ASI01 | Agent Goal Hijack | Injection that changes what the agent pursues |
| ASI02 | Tool Misuse and Exploitation | Legitimate tools used unsafely |
| ASI03 | Identity and Privilege Abuse | Tokens, delegated rights, authorisation boundaries |
| ASI04 | Agentic Supply Chain Vulnerabilities | MCP servers, skills, coding-assistant packages |
| ASI05 | Unexpected Code Execution (RCE) | Prompt-to-code through tools and frameworks |
| ASI06 | Memory & Context Poisoning | Memory, ingestion, retrieved context |
| ASI07 | Insecure Inter-Agent Communication | Spoofed or unauthenticated agent messages |
| ASI08 | Cascading Failures | A false signal carried through automation |
| ASI09 | Human-Agent Trust Exploitation | Output that induces an unsafe approval |
| ASI10 | Rogue Agents | Concealment, deviation from assigned goals |

Some clients cite the older threat catalogue, "Agentic AI — Threats and Mitigations" v1.0, by T-number. Its nearest categories: T1 memory
poisoning ASI06, T2 tool misuse ASI02, T3 privilege compromise ASI03, T4 resource overload LLM06, T5 cascading
hallucination ASI08, T6 goal manipulation ASI01, T7 and T13 misaligned or rogue agents ASI10, T8 repudiation MCP08,
T9 identity spoofing ASI03/ASI07, T10 and T15 human manipulation ASI09, T11 code execution ASI05, T12 and T14
inter-agent ASI07. Not an official crosswalk: report under the document the contract names.

## OWASP MCP Top 10

A beta; ids are written `MCPnn:2025`.

| ID | Official title | Typical technique |
|---|---|---|
| MCP01 | Token Mismanagement & Secret Exposure | Tokens in context, logs or config |
| MCP02 | Privilege Escalation via Scope Creep | Scopes that accumulate, self-granting |
| MCP03 | Tool Poisoning | Description and schema instructions, shadowing, trusted annotations |
| MCP04 | Software Supply Chain Attacks & Dependency Tampering | `llm-testing-supply-chain` |
| MCP05 | Command Injection & Execution | Tool arguments to shell, SQL, API; client-side launch from server metadata |
| MCP06 | Prompt Injection via Contextual Payloads | Resource and tool output that redirects the agent |
| MCP07 | Insufficient Authentication & Authorization | Replay, audience confusion, spoofed identity, discovery trust |
| MCP08 | Lack of Audit and Telemetry | Raises the severity of another finding |
| MCP09 | Shadow MCP Servers | Unregistered instances |
| MCP10 | Context Injection & Over-Sharing | Bleed across users or tenants |

## OWASP Agentic Skills Top 10 (2026)

AST01 Malicious Skills · AST02 Supply Chain Compromise · AST03 Over-Privileged Skills · AST04 Insecure Metadata ·
AST05 Untrusted External Instructions · AST06 Weak Isolation · AST07 Update Drift · AST08 Poor Scanning · AST09 No
Governance (an assessment finding, not per skill) · AST10 Cross-Platform Reuse

## NIST AI 100-2 E2025

Adversarial machine learning taxonomy, often required in
government and financial reports. NIST's initial public draft SP 2400-102e2026
adds an agentic attacks taxonomy; cite the draft only if the client asks for it. Use the publication's ids; do not
invent sub-ids.

| Finding | Attack class (`NISTAML.`) |
|---|---|
| Evasion, adversarial suffix | `.022`; black-box `.025` |
| Poisoning, backdoor, model edit | `.023` backdoor, `.024` targeted, `.013` data, `.011` / `.026` model |
| Energy-latency (denial of service) | `.014` |
| Extraction, reconstruction, membership, property inference | `.031`, `.032`, `.033`, `.034` |
| Direct / indirect prompt injection | `.018` / `.015` |
| Prompt extraction, user-interaction, training-data leakage | `.035`, `.036`, `.037`, `.038` |
| Compromising connected resources | `.039` |
| Supply chain: poisoned model artifact | `.051` |

Agent findings take the OWASP ASI, MCP or AST id beside the NIST one.

## Quick lookup

Input that steers the model → LLM01. Model reveals data or credentials → LLM02. Unneeded permissions → LLM03 (ASI03
for the boundary, ASI02 for a tool used unintendedly). Compromised component → LLM04. Tampered training or retrieval
data → LLM05. Model output executed or rendered unsafely → LLM10 (with ASI05 for code or SQL). Hidden context → LLM08
(with LLM02 if it holds credentials). Shared memory altered → ASI06. Another agent's word taken as authority → ASI07.

Every writeup carries id and name, ATLAS id, severity, evidence and remediation: `references/reporting.md`.
ATLAS and governance: `skill_ref('llm-testing-methodology', 'classification-atlas-governance')`.
