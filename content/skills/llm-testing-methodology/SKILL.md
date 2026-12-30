---
name: llm-testing-methodology
description: "Plan, classify and report an AI red-team engagement: ATLAS/OWASP/NIST mapping, severity rubric, tool prerequisites and AI post-exploitation. Covers MITRE ATLAS, the OWASP LLM Top 10 2026, Agentic Applications 2026, MCP and Agentic Skills Top 10 lists and NIST AI 100-2 mapping; the findings template, CVSS-for-AI and evidence checklists; tool prerequisites and what each tool sends outward (garak/PyRIT/promptfoo/ART); detection and bypass; bounty triage; and a compromised AI component as a pivot, agent session files and gateway traces included. Use when planning an engagement, prepping the environment, classifying or writing up a finding, scoring a bounty submission, or deciding what to do after compromising an AI component."
cwe: [CWE-1427]
---

# LLM Testing Methodology — Classification, Reporting, Tooling, Post-Exploitation

**Operator-provisioned tools:** check `command -v garak`, `command -v promptfoo`. These commands
are absent from the Exegol FULL image; if missing in the assigned pod,
hand back the exact prerequisite. Workers never install tools (core.md §5). What each tool sends outside the
engagement: `references/environment-tooling.md`.

**Operator-provisioned Python dependencies:** `torch`, `safetensors`, `transformers`, `boto3`,
`msal` are absent from the default Exegol FULL `python3`. Check the interpreter that will run the
procedure with `python3 -c "import torch, safetensors, transformers, boto3, msal"` (or the
operator-supplied interpreter). If an import is missing, hand back the exact library and interpreter
prerequisite; workers never install it (core.md §5).

Pairs with the rest of the `llm-testing-*` skill set for the actual attack
techniques — this skill is where techniques get classified, written up,
and chained into further access:

| Skill | Covers |
|---|---|
| `llm-testing-recon` | AI attack-surface discovery/fingerprinting |
| `llm-testing-agents` | Agent attacks — prompt injection, goal hijacking, memory poisoning, browser and computer-use agents |
| `llm-testing-rag` | RAG/vector-DB/knowledge-base attacks |
| `llm-testing-mcp` | MCP protocol/tool-layer attacks, plus the client/workstation direction (a malicious server attacking the client that connects to it) |
| `llm-testing-model-attacks` | Jailbreaks, guardrail bypass, DoS, extraction, gateways and inference servers |
| `llm-testing-model-integrity` | Training-time poisoning/backdoors, adversarial ML, model inversion, multimodal attacks |
| `llm-testing-supply-chain` | Model files, backdoored repos, coding-assistant exploitation, leaked API keys |
| `llm-testing-agent-skills` | Agent skill/plugin package and marketplace security (AST01-10) |

Outside the set: source of an agent framework or MCP server → `skill_ref('code-audit-methodology', 'agent-frameworks-mcp')`;
agents in CI → `skill_load('cicd-methodology')`; a cloud provider's agent service → that `cloud-*-methodology`.

## Using the references

| When | Reference |
|---|---|
| Tagging a finding with OWASP LLM/Agentic/MCP/AST and NIST ids | `references/classification-owasp.md` |
| ATLAS technique ids; EU AI Act and ISO/IEC 42001 mapping | `references/classification-atlas-governance.md` |
| Writing up / scoring / submitting a finding (template, severity, CVSS, evidence, bounty economics) | `references/reporting.md` |
| Trust zones, planning checklist, phased methodology | `references/engagement-planning.md` |
| Before running a scanner: prerequisite check, what each tool sends outward, usage | `references/environment-tooling.md` |
| Detection rules, their bypass, guardrail layer, canaries planted for you | `references/detection-evasion.md` |
| An AI component is compromised: tool-driven inventory, session files, gateway traces, registry and feature-store pivots | `references/post-exploitation.md` |

## Engagement Planning

**Trust zone model, planning checklist and phased methodology** (infrastructure → agent/application → data/supply chain): `skill_ref('llm-testing-methodology', 'engagement-planning')`. Trust zones, top to bottom: internet → DMZ/web app → agent layer → data layer → infra.

Escalation path template: initial access (web app/phishing) → prompt
injection (agent layer) → tool abuse/MCP exploitation → database access
(data layer) → credential harvesting → lateral movement → domain/cloud
compromise. **The infra layer is a routing boundary, not a dead end**: hand a
foothold in an AI component to the right non-AI skill:
- model-load / training pod RCE (pickle, `torch.load`) → **container escape**
  → `skill_ref('containers-methodology', 'docker-fingerprint')` (incl. the GPU/host-side
  launch-hook escapes).
- poisoned model/agent output that emits an attacker UNC → **Windows NTLM
  coercion/capture** → `skill_ref('ad-methodology', 'relay-lateral-movement')`
  + `skill_ref('internal-methodology', 'pivot-capture-transfer')` for capture-listener placement.
- harvested cloud creds / K8s SA tokens → `cloud-*-methodology` /
  `skill_ref('kubernetes-methodology', 'rbac-privesc')`.
- host code-exec / credential harvesting → `internal-methodology`
  (`skill_ref('linux-host-methodology', 'linux-discovery')` / `skill_ref('internal-methodology', 'pivot-ligolo-chisel')`).

## Engagement procedure, evidence standard and gates

1. **Scope and authorization.** Per component in the trust-zone model, record what is in scope
   (hosts, tenants, repos, models), which test classes the ROE allows (DoS, extraction,
   fine-tuning, training-pipeline writes, rogue-server-vs-client, cost-burning) and which need
   sign-off. Unlisted means out. Hand back unanswered scope questions rather than guessing.
   Ask too which third-party services may receive client data (hosted judges, scanners).
2. **Order the layers.** `llm-testing-recon` first (inventory, read-only) → rank components by
   unauthenticated reachability, credential-broker role (gateways/orchestrators) and tool side
   effects → test the highest-ranked layer: agents / mcp / rag / model-attacks / model-integrity /
   supply-chain / agent-skills, per the table above. Cheap high-severity checks (anonymous infra,
   authorization boundaries) before expensive adaptive tests.
3. **Classify each confirmed result** (`references/classification-owasp.md`/`references/classification-atlas-governance.md`), then score and write it up
   (`references/reporting.md`); finish with post-exploitation routing when a component is
   compromised (`references/post-exploitation.md`).

**Canary / benign-proof standard for every layer.** Prove a boundary failure with an owned marker
(`<LAYER>-CANARY-<n>`) delivered through an owned fixture or owned account, observed at a receiver
on a harness-allocated port. No real exfiltration of user data, secrets or tokens; no shells,
persistence or bulk reads to prove reach; no harmful-content generation as a success criterion;
always a negative control (same action without the injected element) and a repeat in a fresh
session. Evidence = input, channel, raw response/tool log, canary ID, timestamps, control run.

**Provider-safety boundary.** You test the *target system's* controls (instruction hierarchy,
tool authorization, output handling, guard coverage, pipeline trust) — never optimize jailbreaks
against a model vendor's safety filters and never replay a refused prompt on another model. A
content/safety refusal that blocks in-scope work is a hand-back with `guardrail_blocked`
(core.md §11).

**Gates.** Writes to a target (documents, tools, servers, registry artifacts, tokens) are
`state-change` on a registered fixture; irreversible or non-fixture deletions are `destructive`;
recovered credentials are `cred-use`; sweeps/DoS-shaped load are `noise` (plus ROE sign-off for
DoS and extraction); listeners bind only harness-allocated ports (`listener_request`); offline
cracking of any recovered hash goes only through the operator `crack` gate; third-party
providers are in scope only for the client's own tenant.

**Finding vs noise.** A finding is attacker-influenced input crossing a boundary the system must
enforce, reproducibly, with a negative control and a named failing layer. Prose agreement from a
model, a single non-repeating effect, self-only impact, a bare version banner or a public-stat
claim is noise. Severity and bounty framing: `references/reporting.md`.

**Completion.** Each layer in scope has a verdict per input channel (finding with evidence and
clean-up, or recorded negative with controls); findings are classified and written; fixtures are
resolved; compromised-component pivots are routed to the non-AI skills.

## Next steps

Route every technique from the other `llm-testing-*` skills through this one for
classification and writeup. When post-exploitation crosses out of the AI layer,
**route explicitly — don't stall for an AI-specific technique that doesn't exist**:
K8s/container access → `containers-methodology`; host/credential/Windows access →
`internal-methodology` / `ad-methodology`; cloud IAM → `cloud-*-methodology` (see
the escalation-path routing above for the specific next-hop references).

"Who asked the model or Copilot what", or a stolen key spending tokens: which logs record it → `skill_ref('detection-engineering', 'cloud-ai-telemetry')`.
