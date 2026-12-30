# Nuclei Templates for AI/MLOps Service Exposure

Paths are relative to `projectdiscovery/nuclei-templates` (`main`):
`https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/<path>`.
Templates get renamed; re-resolve against the operator-provisioned local copy
(`nuclei -tl | grep -i <id>` or `~/nuclei-templates`) before citing an ID in a report. `nuclei` and its template
set are operator-provisioned (`command -v nuclei`; never install or update templates).

## Run discipline

- Target only in-scope hosts from the inventory; run by explicit ID or path list, never `-t http/` or
  `-tags ai` against a whole range. A list of IDs plus `-rl` (rate limit) is a bounded sweep; a wide one is a `noise` gate.
- Prefer detect/panel (info) and GET-only misconfiguration templates. Exclude `intrusive`, `dast`, `rce`
  and fuzzing templates unless a gate names them.
- Record the template ID, matched URL and timestamp as evidence; confirm one hit manually with
  the same GET, stop at the first confirming response.

## Templates (GET-only unless noted)

| Product | Template ID | Path in repo | Request / matcher |
|---|---|---|---|
| Ollama | `ollama-llm-panel` | `http/exposed-panels/ollama-llm-panel.yaml` | `GET /` body `Ollama is running` |
| Ollama | `ollama-improper-authorization` | `http/misconfiguration/ollama-improper-authorization.yaml` | `GET /api/tags` 200 + JSON model list (medium) |
| Langflow | `langflow-detect` | `http/technologies/langflow-detect.yaml` | `GET /api/v1/version`, `GET /` title `Langflow` |
| Langflow | `langflow-api-exposure` | `http/exposures/apis/langflow-api-exposure.yaml` | `GET /api/v1/flows/` 200 + flow JSON (high) |
| Ray | `ray-dashboard` | `http/misconfiguration/ray-dashboard.yaml` | `GET /` body `Ray Dashboard` (critical severity label: the dashboard's Jobs API runs arbitrary entrypoints; the template itself only reads `/`) |
| MLflow | `mlflow-panel` | `http/exposed-panels/mlflow-panel.yaml` | `GET /` body `MLflow` |
| MLflow | `mlflow-unauth` | `http/misconfiguration/mlflow-unauth.yaml` | `GET /ajax-api/2.0/preview/mlflow/experiments/get?experiment_id=0` returns `experiment_id`, `artifact_location` |
| Jupyter Notebook | `jupyter-notebooks-exposed` | `http/misconfiguration/jupyter-notebooks-exposed.yaml` | `GET /` title `Home Page - Select or create a notebook` / no running notebooks / `/lab/api/settings` |
| JupyterLab | `unauth-jupyter-lab` (file `jupyter-lab-unauth.yaml`) | `http/misconfiguration/jupyter-lab-unauth.yaml` | `GET /lab/api/settings/` 200 JSON |
| Jupyter (legacy) | `jupyter-ipython-unauth` | `http/misconfiguration/jupyter-ipython-unauth.yaml` | `GET /ipython/tree` |
| Jupyter panel | `jupyter-notebook` | `http/exposed-panels/jupyter-notebook.yaml` | `GET /jupyter/login`, `/jupyter/lab`, `/jupyter/hub/lti/launch`, `/hub/login` |
| JupyterHub | `jupyterhub-panel` | `http/exposed-panels/jupyterhub-panel.yaml` | `GET /hub/login` |
| JupyterHub | `jupyterhub-default-login` | `http/default-logins/jupyterhub/jupyterhub-default-login.yaml` | **credential guessing: `cred-use`, do not run** |
| Jupyter | `jupyter-notebook-rce` | `http/vulnerabilities/jupyter-notebook-rce.yaml` | **`POST /api/terminals` — creates a terminal: `state-change`, gated** |
| Kubeflow | `kubeflow-dashboard-unauth` | `http/misconfiguration/kubeflow-dashboard-unauth.yaml` | `GET /pipeline/apis/v1beta1/runs?page_size=5&sort_by=created_at%20desc`, `resource_references` + JSON |
| Kubeflow | `kubeflow-pipelines-panel` | `http/exposed-panels/kubeflow-pipelines-panel.yaml` | `GET /` title `Kubeflow Pipelines`, `KFP_FLAGS` |
| Kubeflow | `kubeflow-katib-panel` | `http/exposed-panels/kubeflow-katib-panel.yaml` | `GET /katib/` body `/katib/static/` |
| Gradio | `gradio-detect` | `http/technologies/gradio-detect.yaml` | `GET /` |
| Gradio | `gradio-component-server-lfi` (file `gradio/gradio-lfi.yaml`) | `http/vulnerabilities/gradio/gradio-lfi.yaml` | tagged `intrusive`; POSTs a path to the component server — gated, not recon |
| vLLM | `vllm-api-detect` | `http/exposed-panels/vllm-api-detect.yaml` | `GET /` |
| vLLM | `vllm-openai-api-exposed` | `http/exposures/apis/vllm-openai-api-exposed.yaml` | `GET /v1/models` (medium) |
| llama.cpp | `llamacpp-detect` | `http/technologies/llamacpp-detect.yaml` | `GET /health` |
| LocalAI | `localai-detect` | `http/technologies/localai-detect.yaml` | `GET /` |
| Open WebUI | `openwebui-panel` | `http/exposed-panels/openwebui-panel.yaml` | `GET /`, `/api/config`, `/auth`, `/opensearch.xml` |
| Open WebUI | `openwebui-default-login` | `http/default-logins/openwebui/openwebui-default-login.yaml` | **credential guessing, `cred-use`** |
| LiteLLM | `litellm-unauth-model-exposure` | `http/misconfiguration/litellm-unauth-model-exposure.yaml` | `GET /model/info` (medium) |
| LiteLLM | `litellm-swagger-detect` | `http/technologies/litellm-swagger-detect.yaml` | `GET /` |
| LiteLLM | `litellm-default-login` | `http/default-logins/litellm-default-login.yaml` | **credential guessing, `cred-use`** |
| Flowise | `flowise-panel` | `http/exposed-panels/flowise-panel.yaml` | `GET /` |
| Flowise | `flowise-chatflows-exposure` | `http/exposures/apis/flowise-chatflows-exposure.yaml` | `GET /api/v1/chatflows` (high) |
| Dify | `dify-panel` | `http/exposed-panels/dify-panel.yaml` | `GET /signin`, `GET /` |
| n8n | `n8n-panel` | `http/exposed-panels/n8n-panel.yaml` | `GET /signin` |
| ComfyUI | `comfyui-detect` | `http/technologies/comfyui-detect.yaml` | `GET /` |
| Triton | `nvidia-triton-detect` | `http/technologies/nvidia-triton-detect.yaml` | `GET /v2` |
| TorchServe | `torchserve-detect` | `http/technologies/torchserve-detect.yaml` | `GET /api-description`, `/models`, `/ping` |
| BentoML | `bentoml-detect` | `http/technologies/bentoml-detect.yaml` | `GET /` |
| TensorBoard | `unauthenticated-tensorboard` | `http/misconfiguration/unauthenticated-tensorboard.yaml` | `GET /data/plugins_listing` |
| Argo Workflows | `argo-workflows-unauth` | `http/misconfiguration/argo-workflows-unauth.yaml` | `GET /api/v1/workflows/argo` (high) |
| Chroma | `chroma-db-unauth` | `http/misconfiguration/chroma-db-unauth.yaml` | GET of the collections list, v1 and v2, in the default tenant and database |
| Weaviate | `weaviate-exposure` | `http/misconfiguration/weaviate-exposure.yaml` | `GET /v1/` |
| Qdrant | `unauth-qdrantui` | `http/misconfiguration/unauth-qdrantui.yaml` | `GET /collections` |
| Qdrant | `qdrant-detect`, `qdrant-telemetry-exposure` | `http/technologies/qdrant-detect.yaml`, `http/misconfiguration/qdrant-telemetry-exposure.yaml` | `GET /`; `GET /telemetry` (medium) |
| Milvus | `milvus-detect` | `http/technologies/milvus-detect.yaml` | `GET /`, `/healthz`, and `/healthz` on 9091 |
| Milvus | `milvus-unauth` | `http/misconfiguration/milvus-unauth.yaml` | `POST /v2/vectordb/roles/list`, a read (high) |
| Airflow | `airflow-admin-login-panel` (file `airflow-panel.yaml`) | `http/exposed-panels/airflow-panel.yaml` | `GET /login/`, `/admin/airflow/login` |
| Airflow | `unauthenticated-airflow-instance` | `http/misconfiguration/airflow/unauthenticated-airflow.yaml` | `GET /`, `/admin/` |
| Label Studio | `label-studio-panel` | `http/exposed-panels/label-studio-panel.yaml` | `GET /user/login` |

Other families exist but are **not** recon tools: `dast/ai/ai-prompt-injection.yaml` (ID `ai-prompt-injection`),
`ai-code-execution`, `ai-data-exfiltration`, `ai-safety-bypass` are DAST templates that send prompt-injection
and code-execution payloads at a target; they belong to `llm-testing-agents` testing under its gates, never a recon
sweep. `file/keys/openai-key.yaml` and `http/exposures/tokens/openai/*` are secret detectors for files/responses —
found keys are recorded, not used.

## Not found (do not claim)

No dedicated templates exist for: **Kubeflow notebook controller / central dashboard
panel**, **Ray Jobs API** beyond `ray-dashboard`,
**Text Generation WebUI / Stable Diffusion WebUI (AUTOMATIC1111)**, **Hugging Face TGI**, **KServe**,
**Triton model-repository** checks. For these, use fingerprinting from `references/fingerprinting.md` and the
hand checks in `references/mlops-notebooks.md` and `references/agent-platforms.md`, or write an owned custom template.

## Minimal runs

```bash
# GET-only exposure checks on an in-scope host list (rate limited, bounded)
nuclei -l inscope-hosts.txt -rl 10 -id ollama-llm-panel,ollama-improper-authorization,langflow-detect,mlflow-panel,\
mlflow-unauth,ray-dashboard,unauth-jupyter-lab,jupyter-notebooks-exposed,jupyterhub-panel,gradio-detect,\
kubeflow-pipelines-panel,kubeflow-katib-panel,kubeflow-dashboard-unauth,vllm-openai-api-exposed
```

A hit is an exposure to be confirmed by hand with the read-only request in `mlops-notebooks.md`; route per the
inventory step in the spine. Match on `-id`, not `-tags`: tag sets include the gated/intrusive templates above.
