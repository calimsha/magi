# AI platforms, gateways and inference servers: finding them, and what is open without sign-in

Agent builders, model gateways and inference servers hold provider keys, vector-store and SaaS credentials, or run
code. Recon names each one and records what answers an anonymous caller. Testing them
is `skill_ref('llm-testing-model-attacks', 'serving-gateways')`.

## Fingerprints

| Product | Default port | Identify | Anonymous read that shows the auth state |
|---|---|---|---|
| Langflow | 7860 | `/api/v1/version`, `langflow` in JS | `GET /api/v1/flows/`: flow JSON means open |
| Flowise | 3000 | UI title, `GET /api/v1/ping` | `GET /api/v1/chatflows` |
| Dify | 80/443 | Dify branding, `/console/api/setup` | the same: setup not done means anyone can claim the admin |
| n8n | 5678 | `/healthz` | `GET /rest/settings`: sign-in method, SSO, and `showSetupOnFirstLoad` (true: the owner account is unclaimed); recent releases give the version only after sign-in |
| Open WebUI | 3000, 8080 | UI title | `GET /api/config`: version, sign-in, open sign-up |
| LiteLLM | 4000 | `/health/liveliness`, `x-litellm-*` response headers, `/ui` | `GET /model/info`, `GET /v1/models` |
| Ollama | 11434 | body `Ollama is running`, `/api/version` | `GET /api/tags` |
| vLLM | 8000 | `/version` | `GET /v1/models`; `GET /metrics`, which its API key does not cover |
| SGLang | 30000 | `/get_model_info` | `GET /get_server_info` |
| llama.cpp | 8080; RPC 50052 | `/health` | `GET /props`; an open RPC port is the fact |
| Triton | 8000, 8001 | `GET /v2` | the same |
| Ray | 8265 | `Ray Dashboard` | `GET /api/version`, `GET /api/jobs/` |
| MLflow | 5000 | `MLflow` page | `GET /ajax-api/2.0/mlflow/experiments/search?max_results=1` |
| ComfyUI | 8188 | UI title | `GET /system_stats` |

Ports and paths are defaults; a reverse proxy moves them. Port 8080 is also Weaviate's and 3000 any web app's:
identify by response shape. Self-hosted model runners outside the sanctioned stack:
`skill_ref('llm-testing-recon', 'architecture-shadow')`. Notebooks and Kubeflow:
`skill_ref('llm-testing-recon', 'mlops-notebooks')`.

## Half a sign-in

**Assumption:** a refusal on the front page means the product is closed.
**Where and test**, GETs only, without a cookie or key:

- the UI (redirects to sign-in) against its API (`/api/...`, `/openapi.json`);
- inference routes against server-info, settings, metrics, debug and dashboard routes, which can return the server's
  own API keys;
- the gateway's address against the backend's own port, which the gateway's check does not protect;
- a public, shared or embedded view (flow, chatbot, webhook) against the editor: what the public one exposes of the
  flow, its prompts and its tool configuration;
- a setting that signs every caller in (Langflow's automatic login, open sign-up in `/api/config`): record that the
  route hands out a token or an account, and take neither.

**Proof:** the anonymous response beside the refusal at the front.
**Not it:** health and version routes, or a model list the application publishes anyway.

## Record, per instance

Product and version as observed, address and exposure, each anonymous route that answered, whether it holds provider
keys or credentials (names and types only if a listing shows them), and whose it is. Read no flow's secrets, create no
account, run no flow, redeem no key, try no default password (`cred-use`).

A version is a lead: `skill_load('cve-research')` says what is known against it.

Route: anything open or half open, and every gateway →
`skill_ref('llm-testing-model-attacks', 'serving-gateways')`; MCP nodes or servers on the platform →
`skill_load('llm-testing-mcp')`.
