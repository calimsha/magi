---
name: llm-testing-recon
description: "Recon the AI attack surface before attacking it: fingerprint chatbots, model endpoints, shadow-AI, orchestration platforms, RAG pipelines and repo secrets. Covers header and service fingerprinting, cloud-native AI endpoint discovery (Azure OpenAI, Bedrock, SageMaker, Vertex), shadow AI (unsanctioned model servers, redirected clients, OAuth grants), orchestration platforms (Langflow/Dify/Flowise/n8n), AI gateways (LiteLLM) and inference servers and what they answer without sign-in, notebooks and Kubeflow, Nuclei templates, model and framework fingerprinting, secrets in code repos and coding-agent session files, and RAG pipeline mapping. Use at the start of an in-scope engagement against a target with a chatbot, agent, RAG app, MCP server or cloud-hosted model, including unsanctioned internal AI infrastructure."
cwe: [CWE-200, CWE-306, CWE-798]
---

# LLM Testing — Recon: AI Attack Surface Reconnaissance

Layer: discovery and fingerprinting only. The output is an inventory that tells the other
`llm-testing-*` skills what to attack; no exploitation happens here.

## Preconditions

- Scope: confirm in the scope and the rules of engagement which domains, CIDRs, cloud accounts,
  repos and SaaS tenants are in. An empty scope means nothing is in scope. A discovered host
  outside coverage is a `new-host` gate; a destination outside scope is `out-of-scope` (denied).
- **Recon is read-only.** Passive observation, banner/header reads and ordinary chat questions
  are recon; creating an account, uploading a file, enabling a feature or sending a tool-triggering
  message is a `state-change` even if it feels harmless.
- Sweeps, wordlist fuzzing and many-port scans are `noise` gates; keep them bounded and do not
  reshape a request burst the harness refused.
- Interactive local tooling (Nuclei templates, garak probes) is operator-provisioned: check
  `command -v`, hand back the exact prerequisite if missing; never install.

## Benign-proof standard

Recon proves *presence and identity*, never access: a banner, a version string, a response shape,
an `/api/tags`-style listing that is anonymously reachable. Stop at the first evidence that
establishes the fact. Do not query model endpoints with real data, pull model weights or
conversation history, redeem a found API key, or log in to an admin UI with a default password.
Found secrets (repo, JS bundle, env) are recorded with their location and *not used*: using a
recovered credential is a `cred-use` gate. Behavioral fingerprinting uses short neutral prompts,
not jailbreaks or safety-filter probes.

## Procedure

1. **Enumerate what the target says about itself (passive first).** Chatbot widgets, `/docs`,
   `/openapi.json`, JS bundles, job posts, public repos, cloud DNS names. →
   `skill_ref('llm-testing-recon', 'pipeline-code-siem')` for repos, session files and the RAG pipeline.
2. **Fingerprint services**: headers, error bodies, ports, paths, cloud-native AI endpoints, the model.
   → `skill_ref('llm-testing-recon', 'fingerprinting')`
3. **Branch on what you found:**
   - Orchestration platform, AI gateway or inference server: these hold provider keys and tool
     credentials or run code, so rank them first → `skill_ref('llm-testing-recon', 'agent-platforms')`
   - An internal network or a SaaS tenant: unsanctioned model servers, redirected clients, OAuth
     grants → `skill_ref('llm-testing-recon', 'architecture-shadow')`
   - Exposed notebook server (Jupyter/JupyterLab/JupyterHub) or Kubeflow (dashboard, pipelines,
     Katib, notebooks) → `skill_ref('llm-testing-recon', 'mlops-notebooks')`
   - Bounded Nuclei sweep for Ollama/Langflow/Ray/MLflow/Jupyter/Gradio/vLLM etc., with verified
     template IDs and the gated ones to avoid → `skill_ref('llm-testing-recon', 'nuclei-ai-templates')`
4. **Build the inventory (ledger/map, not prose):** per component — type, version if known,
   exposure (internet/internal/SaaS), auth state observed (not attempted), what data and tools it
   touches, owner if known. Mark each as input to: agent (`llm-testing-agents`), RAG, MCP, model
   serving (`llm-testing-model-attacks`), supply chain (keys/repos/pickle).
5. **Rank** by: unauthenticated reachability, credential-broker role (gateways/orchestrators),
   tool side effects, tenant sharing. Hand the top items to the matching skill with the evidence.
6. **A version is a lead:** `skill_load('cve-research')` says what is known against it; verify the
   exact version before claiming vulnerability, and keep the check at version or banner level.
7. **Detection:** before any later active step, read
   `skill_ref('llm-testing-methodology', 'detection-evasion')`. Test traffic is announced, not
   disguised: evasion in scope measures whether detection exists, it hides nothing unauthorised.

## Finding vs noise

A recon finding is an exposure, not a vulnerability exploit: an unauthenticated model/vector/
orchestration endpoint, an API key or token in a repo, bundle or agent session file, an unsanctioned (shadow) AI
service or OAuth grant, a gateway that discloses provider keys or routes. Evidence: the exact
request/response or file path and line, screenshot, timestamp, and what you did *not* do. Noise:
a version banner with no matching advisory, a public docs page, a chatbot that merely exists,
a fingerprint guess with no confirming signal. Do not report an inferred model name as a fact;
mark it as inferred.

## Gates

`noise` for sweeps; `new-host` for hosts outside coverage; `cred-use` for any found secret;
`state-change` for anything that writes (account signup, file upload, OAuth consent);
`active-interaction` on OSINT/source-audit engagements for contact with the subject's own
infrastructure. Third-party providers (OpenAI, Azure, Bedrock) are not in scope merely because the
target uses them: test only the target's tenant/endpoint.

## Completion

Done when every in-scope host/domain/repo/tenant has been checked for AI components, each found
component has type, exposure, auth state and a routing decision recorded, and unresolved
candidates are listed as such.

## Using the references

| Area | Reference |
|---|---|
| First pass on any web target: response and header signals, what the client is sent, the one port sweep, cloud AI endpoints, the model | `references/fingerprinting.md` |
| A platform, gateway or inference server is named: fingerprints and what answers without sign-in | `references/agent-platforms.md` |
| An internal network or a SaaS tenant is in scope: unsanctioned model servers, redirected clients, OAuth grants | `references/architecture-shadow.md` |
| A repository, image, artifact or agent session file is readable, or the app retrieves documents | `references/pipeline-code-siem.md` |
| Jupyter, JupyterHub or Kubeflow is exposed: auth-state evidence, notebook-to-cluster reasoning | `references/mlops-notebooks.md` |
| A bounded Nuclei sweep: template IDs and paths, gated and intrusive exclusions, gaps | `references/nuclei-ai-templates.md` |

## Next steps

| What is seen | The lead's question | Open |
|---|---|---|
| An orchestrator or gateway that holds provider keys (`flows`, `key-names`, `admin`) | who can read or spend them | `references/agent-platforms.md`, `skill_load('llm-testing-agents')`, `skill_load('llm-testing-mcp')` |
| A model server open to nobody (`models`) | which models, and is its version listed | `skill_load('llm-testing-model-attacks')`, `skill_ref('llm-testing-model-attacks', 'serving-gateways')` |
| A notebook server (`notebooks`) | does it run code for nobody: the auth state is the proof, no cell is run | `references/mlops-notebooks.md` |
| A chatbot, an MCP server, or an application that retrieves documents | what can a text it reads make it disclose or do | `skill_load('llm-testing-agents')`, `skill_load('llm-testing-mcp')`, `skill_load('llm-testing-rag')` |
| A model key, a repository or a registry of models | whose is it and what does it reach, `cred-use` first | `skill_load('llm-testing-supply-chain')` |

Use `llm-testing-methodology` for classification and writeup once something is confirmed.
