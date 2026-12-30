# LLM Engagement Planning — Trust Zones, Checklist, Phases

## Trust zone model

```
INTERNET
 └─ DMZ/Web App:      AI Chatbot · API Gateway
     └─ Agent Layer:  Agent+MCP Tools · A2A Orchestrator+Agents
         └─ Data Layer:   Vector DB/RAG Pipeline · Model Serving/Registry
             └─ Infra:    K8s/GPU Nodes · Cloud IAM/CI-CD   (→ containers-methodology · internal-methodology · ad-methodology · cloud-*-methodology)
```

Engagement planning checklist: inventory all AI components,
identify trust boundaries between zones, document crown jewels (models,
training data, production secrets), plan attack paths with explicit
assumptions and maintain an assumption register as intel develops, document
expected blue-team telemetry at each step.

## Phased Engagement Methodology

```
Phase 1 — Infrastructure (fastest path to impact)
  Scan for exposed model servers/vector DBs/MLflow, version-check
  against CVEs, unauthenticated access = P1 (see llm-testing-model-attacks)

Phase 2 — Agent/Application layer
  Enumerate MCP servers/agent tools, test indirect PI
  end-to-end, garak for breadth + PyRIT for adaptive depth, test
  jailbreak → tool abuse chains (see llm-testing-agents, llm-testing-mcp)

Phase 3 — Data/Supply chain
  Test RAG poisoning (PoisonedRAG methodology), audit vector DB auth/key
  scope, check for pickle-format models, review AI coding assistant
  configs for hidden Unicode, check for training-pipeline poisoning
  exposure (see llm-testing-rag, llm-testing-supply-chain,
  llm-testing-model-integrity)
```
