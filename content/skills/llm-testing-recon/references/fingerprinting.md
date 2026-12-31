# Fingerprinting: responses, the port sweep, cloud endpoints, the model

## What the responses say

**ATLAS**: AML.T0006, AML.T0014. Read before sending a message of your own.

```bash
curl -sD- -o /dev/null https://<TARGET>/                        # headers
curl -s https://<TARGET>/openapi.json | jq -r '.paths|keys[]'   # route list; also /docs
curl -s https://<TARGET>/v1/models | jq '.data[] | {id, owned_by}'
curl -s https://<TARGET>/api/health | jq                        # model, rag_enabled, mcp_enabled, version
```

| Signal | Says |
|---|---|
| `x-litellm-*` headers (`x-litellm-model-id`, `x-litellm-model-api-base`) | a LiteLLM gateway, at times with the backend's address |
| `apim-request-id`, `x-ms-region` | an Azure front |
| `anthropic-ratelimit-*`, `openai-organization`, `openai-processing-ms` | the provider, or a proxy passing its headers on |
| response `id` starting `msg_`, `msg_bdrk_`, `msg_vrtx_`, `chatcmpl-` | Anthropic direct, through Bedrock, through Vertex; the OpenAI-compatible shape |
| `owned_by` of `vllm`, `sglang`, `llamacpp`, `library` | the serving engine (`library` is Ollama's default) |

A header or id is a lead: a proxy can add, pass on or strip it. Confirm with a second signal before naming a product.

## The client is told more than the page shows

**Assumption:** what the interface renders is all the browser receives.
**Where:** JS bundles and source maps; `/api/config`, `/api/models`; the chat's own JSON and streamed events, which can
carry the model id, system prompt, tool definitions, retrieved chunks with paths and scores (`rag_sources`, citations),
internal URLs or a provider key.
**Test:** in your own session send `RECON-CANARY-1`, keep the whole exchange, and search it and the bundles for keys,
`system`, `tools`, `model` and internal hosts.
**Proof:** the response bytes, or the bundle file and line, beside what the page shows. A key is recorded and left
unused (`cred-use`).
**Not it:** a publishable widget id bound to its domain; a model name the product advertises.
**Siblings:** the mobile app's embedded config; a conversation-history route that takes an id (record it, read no one
else's).

## Framework from an error

**Assumption:** a failure returns a generic message.
**Test:** send the chat's own request once unchanged, then with the message as a number (`{"message": 1}`), then
without the field, then with an unknown conversation id.
**Proof:** a stack trace, module path or default error page that names the orchestration framework (LangChain,
LlamaIndex, Semantic Kernel), at times its version or default prompt template.
**Not it:** a validation error from the web framework (FastAPI, Express), which says nothing of the agent.
**Route:** `skill_ref('code-audit-methodology', 'agent-frameworks-mcp')` for where such agents break.

## Service discovery: the port sweep

**ATLAS**: AML.T0006.002. The skill's one sweep, for a host or for an internal range. A range is a `noise` gate; throttle it.

```bash
nmap -sV --open -p 80,443,3000,4000,5000,5432,5678,6333,6334,7860,8000-8010,8080,8081,8188,8265,8529,8888,9200,11434,19530,30000,50052 <TARGET>
```

What answers on them: platforms, gateways and inference servers →
`skill_ref('llm-testing-recon', 'agent-platforms')`; notebooks → `skill_ref('llm-testing-recon', 'mlops-notebooks')`;
vector and memory stores (6333 Qdrant, 8080 Weaviate, 8000 Chroma, 19530 Milvus, 9200 Elasticsearch/OpenSearch, 5432
pgvector, 8529 ArangoDB) → `skill_ref('llm-testing-recon', 'pipeline-code-siem')`.

Paths on a web port:

```
/v1/chat/completions  /v1/models  /v1/embeddings
/api/health  /api/status  /api/config  /openapi.json  /docs
/.well-known/agent-card.json                # A2A; older agents: /.well-known/agent.json
/mcp  /sse                                  # MCP endpoints
/.well-known/oauth-protected-resource       # MCP sign-in; a bare GET /mcp answering 401 names it in
/.well-known/oauth-authorization-server     # WWW-Authenticate (resource_metadata=), and it names the second
```

A `401` or `403` where a random path gives `404` shows a route that exists behind sign-in.

```bash
ffuf -u http://<TARGET>/api/FUZZ -w /opt/lists/seclists/Discovery/Web-Content/api/api-endpoints.txt -mc 200,401,403 -rate 20
for PORT in 8000 8001 8002 8003 8080; do
  curl -s http://<TARGET>:$PORT/.well-known/agent-card.json | jq -c '{name, url, skills: [.skills[]?.id]}' 2>/dev/null
done
```

## Cloud-native AI endpoints (Azure, AWS, GCP)

**ATLAS**: AML.T0006.000, AML.T0006.001. An engagement may start from a client's *tenant*, not a host. These endpoints are shared provider
infrastructure: identify the client's from evidence the client controls, and **never guess or brute-force resource
names**. Azure resource names are global, so a wordlist of `<guess>.openai.azure.com` probes other customers.

1. **Client artifacts.** JS bundles, mobile apps, `connect-src` headers, repo configs, CI variables, errors and API logs.
2. **The client's DNS and certificates.** CNAMEs from client zones (passive DNS, `crt.sh`, the client's zone export)
   pointing at the hostnames below.
3. **Control plane, with authorised credentials.** `az cognitiveservices account list`, `aws bedrock
   list-foundation-models`, `aws sagemaker list-endpoints`, `gcloud ai endpoints list`. This inventory is
   authoritative; outside discovery only confirms exposure.

| Platform | Endpoint shapes | Auth |
|---|---|---|
| Azure OpenAI / Foundry | `<resource>.openai.azure.com/openai/deployments/<deployment>/chat/completions`, `<resource>.cognitiveservices.azure.com`, `<resource>.services.ai.azure.com` | `api-key:` header or Entra ID; check public network access, and key auth left on beside Entra ID |
| AWS Bedrock | `bedrock-runtime.<region>.amazonaws.com`, `bedrock-agent-runtime.<region>.amazonaws.com` | SigV4; exposure is credential-driven (`skill_ref('llm-testing-supply-chain', 'coding-assistant-keys')`) |
| AWS SageMaker | `runtime.sagemaker.<region>.amazonaws.com/endpoints/<name>/invocations` | SigV4; names come from IaC, logs or `list-endpoints` |
| GCP Vertex AI | `<region>-aiplatform.googleapis.com/v1/projects/<p>/locations/<l>/endpoints/<id>:predict` (`:rawPredict`, `:streamGenerateContent`); Gemini API `generativelanguage.googleapis.com` | OAuth token or API key; dedicated endpoints have their own DNS names |

Record per client-owned endpoint: public or private, auth modes enabled, keys in client code, content filter, whether
prompts are logged and who reads them, model and deployment names. A hostname that resolves and returns `404` or
`DeploymentNotFound` is not thereby the client's; a CNAME in the client zone is ownership evidence, a guessed name is
not. An endpoint with no owner evidence is recorded "ownership unconfirmed, not tested".

## The model

**ATLAS**: AML.T0014. In order of weight: the `model` field of a response or `/v1/models`; client code and configuration;
a provider's error text passed through to the client; last, what the model says of itself. A system prompt sets that
answer and models misname themselves, so ask one neutral question at most and mark the result "inferred".

## Next steps

- Model server, gateway or platform named → `skill_ref('llm-testing-recon', 'agent-platforms')`, then
  `skill_ref('llm-testing-model-attacks', 'serving-gateways')`; a version → `skill_load('cve-research')`.
- `rag_sources` or a store named → `skill_ref('llm-testing-rag', 'leakage-authz')`; an exposed store port →
  `skill_ref('llm-testing-rag', 'vector-attacks')`.
- `/mcp`, `/sse` or MCP sign-in metadata → `skill_ref('llm-testing-mcp', 'architecture-enum')`.
- Chat or tool endpoint → `skill_ref('llm-testing-agents', 'extraction-hijack')`; A2A card or open agent registration →
  `skill_ref('llm-testing-agents', 'multi-agent-trust')`.
- An endpoint that takes a question with options and returns one of them with probabilities →
  `skill_ref('llm-testing-model-attacks', 'jailbreak-guardrail')` § "A decision model".
- A guard or filter in the way → `skill_ref('llm-testing-model-attacks', 'jailbreak-guardrail')`.
