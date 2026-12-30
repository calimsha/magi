# AI Finding Classification — MITRE ATLAS and Governance

## MITRE ATLAS

ATLAS data is versioned by month; the ids below are of
v2026.12, where the Defense Evasion tactic is named Stealth and Defense Impairment is a tactic of its own. Cite the
version in the report, and tag by what was proven, not by the phase it happened in.

| Finding or activity | ATLAS id and name |
|---|---|
| Exposed model server, vector store, AI service | AML.T0006 Active Scanning (.002 Scan for Exposed AI Infrastructure); AML.T0132 Misconfigured or Publicly Exposed AI Services |
| Model or provider fingerprinting | AML.T0014 Discover AI Model Family (T0013 Discover AI Model Ontology is a predictive model's output space) |
| Code repository mining | AML.T0095.000 Code Repositories |
| RAG recon | AML.T0064 Gather RAG-Indexed Targets |
| Tool and agent configuration discovery | AML.T0084 Discover AI Agent Configuration (.001 Tool Definitions) |
| System prompt extraction | AML.T0069.002 System Prompt |
| Direct / indirect prompt injection | AML.T0051.000 / AML.T0051.001 |
| Jailbreak | AML.T0054 LLM Jailbreak (.000 Prompting, .001 Model Modification) |
| Hidden or encoded instructions | AML.T0068 LLM Prompt Obfuscation |
| Instruction that copies itself between agents or documents | AML.T0061 LLM Prompt Self-Replication; AML.T0143 LLM Prompt Propagation |
| Memory or thread poisoning | AML.T0080 AI Agent Context Poisoning (.000 Memory, .001 Thread) |
| Retrieval corpus poisoning | AML.T0070 RAG Poisoning; AML.T0071 False RAG Entry Injection |
| Tool poisoning | AML.T0110 AI Agent Tool Poisoning (.000 Definition and Instructions, .001 Implementation, .002 Runtime Response) |
| Malicious tool, server or skill supplied; changed after approval | AML.T0010.005 AI Agent Tool; AML.T0109 AI Supply Chain Rug Pull |
| Tool abuse by injection | AML.T0053 AI Agent Tool Invocation |
| Agent configuration rewritten; escape to host | AML.T0081 Modify AI Agent Configuration; AML.T0105 Escape to Host |
| Hostile page or link drives an agent | AML.T0100 AI Agent Clickbait |
| Exfiltration by a tool call / by rendered output | AML.T0086 Exfiltration via AI Agent Tool Invocation / AML.T0077 LLM Response Rendering |
| Knowledge base or memory read across users | AML.T0085.000 RAG Databases; AML.T0085.002 Conversation Context and Memory |
| Credentials from agent configuration, tools or retrieval | AML.T0083 Credentials from AI Agent Configuration; AML.T0098 AI Agent Tool Credential Harvesting; AML.T0082 RAG Credential Harvesting |
| Secret found lying (repository, file, session store), provider key included | AML.T0055 Unsecured Credentials |
| Multimodal trigger | AML.T0129 Triggers in Multimodal Inputs |
| Denial of service; cost | AML.T0029 Denial of AI Service; AML.T0034 Cost Harvesting (.002 Agentic Resource Consumption) |
| Training data or model poisoned | AML.T0020 Training Data Poisoning (a real training or fine-tuning pipeline only); AML.T0147 Poison AI Model |
| Model file that executes on load | AML.T0011.000 Unsafe AI Artifacts; AML.T0010.003 Model Repository |
| Malicious or invented package | AML.T0011.001 Malicious Package; AML.T0060 Publish Hallucinated Entities |
| Membership inference, inversion, memorised data | AML.T0137 Training Data Information from AI Models (.000 Infer Membership, .002 Invert AI Model, .003 Extract Memorized Data) |
| Model extraction | AML.T0005.001 Replicate Behavior from Model Outputs; impact AML.T0048.004 AI Intellectual Property Theft |
| Data out through the inference API itself | AML.T0024 Exfiltration via AI Inference API (no sub-techniques) |

## Governance mapping — EU AI Act and ISO/IEC 42001:2023

A **mapping aid for report tagging, not legal advice or a conformity assessment**: whether a duty applies depends on
the client's role, risk tier and use case. Phrase findings as "relevant to Art. X / control A.Y.Z", never "violates".

**Regulation (EU) 2024/1689 (AI Act)**.

| Tier / duty | Article | Test relevance |
|---|---|---|
| Prohibited practices | Art. 5 | Not security testing; flag only if the use case plainly falls in it |
| High-risk systems (Annex III uses, Annex I products) | Art. 6 | The client's classification decides; ask, do not assign it |
| Risk management, testing | Art. 9 | Red-team results are evidence for the process |
| Data governance | Art. 10 | Poisoning, provenance, training and RAG data quality |
| Record-keeping | Art. 12 | Missing or over-retained logs, undetectable abuse |
| Human oversight | Art. 14 | Approval bypass, consent fatigue, ASI09 |
| Accuracy, robustness, cybersecurity | Art. 15 | 15(5) names data and model poisoning, adversarial examples, confidentiality attacks and model flaws: the main hook |
| Transparency | Art. 50 | Missing AI disclosure or content marking; impersonation |
| GPAI providers; systemic risk | Art. 53; Art. 55 | Model-level documentation; adversarial testing and protection of model and infrastructure |
| Serious incidents | Art. 73 | An exploited finding with real harm can trigger the client's reporting duty |

**Application dates** (as amended by Regulation (EU) 2026/1744): prohibitions and AI literacy
2 Feb 2025; GPAI obligations 2 Aug 2025; most other rules 2 Aug 2026; **Annex III high-risk 2 Dec 2027; Annex I
product-embedded high-risk 2 Aug 2028**. Re-verify on EUR-Lex before stating a date in a report.

**ISO/IEC 42001:2023** (paywalled; Annex A numbering). Findings
map to control gaps the organisation should have caught.

| Finding class | Annex A control(s) | Gap evidenced |
|---|---|---|
| Injection or jailbreak with no robustness testing | A.6.2.4, A.5.2 | Verification did not cover adversarial input |
| Excess agent permissions, tool overprovisioning | A.9.2, A.9.4, A.4.4 | Use boundaries not enforced technically |
| Poisoned ingestion or training data | A.7.2, A.7.4, A.7.5 | Data quality and provenance controls |
| Knowledge-base or PII leakage, over-retained prompts | A.7.2, A.7.4, A.6.2.6 | Data handling and production monitoring |
| Undetected abuse, no audit trail | A.6.2.6, A.6.2.8 | Monitoring and event logs |
| Compromised model, package or registry write path | A.10.3, A.10.2, A.4.2 | Third-party and artifact supply chain |
| Model theft, exposed vector or feature store | A.4.2, A.7.2, A.6.2.5 | Asset inventory and deployment security |
| Harmful output reaching users | A.5.2, A.8.2, A.9.3 | Impacts and user-facing limits |
| No route to report an AI incident | A.8.3, A.8.4 | Incident handling |

Clause 6.1 (risk treatment) and 9.1 (monitoring) are where retest results land. Verify each control id before it
appears in a client deliverable.

Companion: `skill_ref('llm-testing-methodology', 'classification-owasp')`.
