# Notebook Servers and Kubeflow — Exposure Recon

Layer: discovery of Jupyter/JupyterLab/JupyterHub and Kubeflow surfaces and what their auth state
means. Read-only GETs only. Execution on a kernel, terminal creation, notebook/pipeline writes and
token use all leave recon (gates below). Automated sweeps for these products →
`skill_ref('llm-testing-recon', 'nuclei-ai-templates')`.

## Jupyter / JupyterLab / JupyterHub

An unauthenticated notebook server is **code execution as the server's OS user by design**, so the *finding* is the auth state;
the proof never needs execution.

### Discovery (passive/banner first)

- Default port 8888 (JupyterHub's public proxy 8000, hub API 8081 — upstream defaults, version-dependent). Titles/markers:
  `Home Page - Select or create a notebook`, `JupyterLab`, `JupyterHub`; paths `/tree`, `/lab`,
  `/hub/login`, `/user/<name>/`, `/jupyter/…` behind a reverse proxy, `/ipython/tree` on legacy installs.
- Token auth is the default and the token is not guessable:
  a `?token=` URL, `Authorization: token …` header or login-form password. A server started with
  a password, or with auth disabled (empty token/password), shows **no** token challenge. Observe
  which of these you get; never try tokens, passwords or JupyterHub default logins.
- Tokens leak through: `jupyter server list` output, shell history, CI logs, shared screenshots,
  Referer headers, repo READMEs. A found token is recorded with its location and `cred-use` gated.

### Read-only auth-state evidence

The Jupyter Server REST surface: `/api/status`, `/api/kernelspecs`, `/api/kernels`, `/api/sessions`, `/api/terminals`,
`/api/contents/{path}`, `/api/me`, `/api/config/{section}`.

| Request (GET only) | Unauthenticated 200 means | Stop condition |
|---|---|---|
| `/api/status` | server reachable and answering the API without credentials | first 200 with JSON shape |
| `/api/kernelspecs` | kernels can be launched (names/languages listed) | listing only; do not start one |
| `/api/me` | identity/permissions of the anonymous caller | one call |
| `/api/kernels`, `/api/sessions` | **other users' live kernels/sessions visible** (a running kernel = live memory and tokens) | record count and kernel names, not content |
| `/api/contents/` | file tree readable (notebooks often hold keys) | record the top-level listing; do not open files |

401/403 or a redirect to `/login` is the control working: record it as the result. Unauthenticated
`/api/kernels` plus `/api/terminals` is equivalent to a shell. Proof = the read-only JSON above with
timestamp; that is enough for Critical severity by itself. Do not: `POST /api/kernels`, `POST /api/terminals`,
open a websocket channel, execute a cell, or read `/api/contents/<file>` bodies without an owned-fixture gate.

Shipped Nuclei checks differ in intrusiveness: `unauth-jupyter-lab` and `jupyter-ipython-unauth`
and `jupyter-notebooks-exposed` are GET-only; **`jupyter-notebook-rce` issues `POST /api/terminals`,
which creates a terminal on the target — treat it as a `state-change` and do not run it on a
client server without the gate** (see the nuclei reference).

### Running kernel or terminal on a client server (gated)

Executing code, even `print`, on a kernel/terminal of a client system is a `state-change`. If scope
and gates allow it: use a **new kernel you create and then delete**, run one canary
(`print('JUPYTER-CANARY-<random>')`), never attach to an existing user kernel or session,
never read the kernel's environment, `~/.ssh`, cloud credential files or mounted service-account tokens.
Report the canary output and the owner to fix.

### Notebook → cluster pivot reasoning (no action here)

Where the notebook runs decides the blast radius; record it as an observation to route, not test it:

- **Pod** (Kubeflow, JupyterHub on Kubernetes/zero-to-jupyterhub, cloud notebooks): the process
  owns a mounted ServiceAccount token (`/var/run/secrets/kubernetes.io/serviceaccount/`), an in-cluster
  API reachable at `kubernetes.default.svc`, and often cloud workload identity (IRSA/GKE WI) and node metadata
  access. The question is what that SA and identity can do, answered by `auth can-i --list` on the token
  *only after* `cred-use` approval → `skill_ref('kubernetes-methodology', 'rbac-privesc')`
  and the cloud-identity section of `skill_ref('kubernetes-methodology', 'cloud-identity')`.
- **VM/host**: user home dirs, cloud instance profile, SSH keys, mounted object stores; hand to
  `cloud-*-methodology` / `internal-methodology`.
- **JupyterHub**: single-user servers are separate pods/processes, but the hub API token and spawner
  config (`/hub/api`) are the shared control plane; an exposed hub login is a panel, not a finding, until
  the auth mode (open sign-up, default creds) is observed read-only.

Rank notebook exposures above model endpoints: they hold data-science credentials and bridge into the compute cluster.

A shared workspace is a second surface where the sign-in is sound: a file or notebook another user can write is opened
with your session, and its name, HTML or cell output can run script or mark itself trusted. Record who can write what
others open; test it only between two owned users.

## Kubeflow

Components and read-only fingerprints (Central Dashboard at `/`, behind Istio + an auth proxy such as
Dex/oauth2-proxy in the community distribution):

| Component | Fingerprint | Notes |
|---|---|---|
| Central Dashboard | login redirect to the identity provider; `/` after auth | profile selector in the top bar |
| Pipelines UI/API | `/pipeline/` (title "Kubeflow Pipelines", `KFP_FLAGS` in page); API under `/pipeline/apis/v1beta1/…` (v1) | v2 API paths `…/apis/v2beta1/…` |
| Katib | `/katib/` with `/katib/static/` assets | hyperparameter jobs run user containers |
| Notebooks (notebook controller + web app) | `/jupyter/` web app; `Notebook` custom resources (`kubeflow.org`) | each notebook is a pod |
| KServe/Training operators | cluster CRDs; not web-fingerprinted here | read via RBAC checks only |

### Background (use to reason about impact)

- A **Profile** is a CRD wrapping a Namespace; owner gets RoleBinding `namespaceAdmin` to ClusterRole
  `kubeflow-admin`; each contributor gets `kubeflow-edit`/`kubeflow-view` plus an Istio
  `AuthorizationPolicy`. Each profile namespace also gets ServiceAccounts `default-editor` and
  `default-viewer` bound to `kubeflow-edit`/`kubeflow-view`. Notebook and pipeline pods normally run as `default-editor`.
- KFP isolation is per-namespace and enforced by the API server; **pipeline definitions are shared
  across namespaces**, and there are **no hard security guarantees about profile
  isolation** beyond Kubernetes namespaces. Treat cross-profile leakage as a hypothesis to check.
- In-cluster KFP access uses a projected SA token at `/var/run/secrets/kubeflow/pipelines/token`
  (`KF_PIPELINES_SA_TOKEN_PATH`), injected by PodDefaults. A notebook pod therefore holds both the Kubernetes
  SA token and a KFP-audience token.

### Read-only first, in order

1. Fingerprint paths above; record auth state (IdP redirect vs. content) — do not follow login flows.
2. Unauthenticated pipeline API: `GET /pipeline/apis/v1beta1/runs?page_size=5` returning JSON with
   `resource_references` is what Nuclei `kubeflow-dashboard-unauth` checks; one response is the proof
   (it lists run metadata of other users). Record run count, not run contents or parameters.
3. With a *supplied* test account (not found creds): note which profiles the account sees; the
   isolation check is one GET against a **second owned profile** namespace the account is not a
   contributor of (KFP v1 list endpoints take a namespace resource-reference filter; copy the parameter names from the UI's own requests). 403 is the control working.
   Repeat it with the namespace parameter empty or absent, and on both API versions (`v1beta1`, `v2beta1`): a check
   keyed on the parameter is skipped when there is none. The same hole on upload routes is a write, tested in
   `skill_ref('llm-testing-supply-chain', 'notebook-pipeline-trust')`.
4. Standalone KFP/Katib/notebook web apps without Istio auth (port-forward-style exposures, NodePorts) are
   the typical internet finding; the multi-user auth proxy is the control to look for.

### Gated, owned-namespace only

Creating a Notebook, PodDefault, pipeline run, Katib experiment or Profile is a `state-change`; each
runs user-chosen containers in the cluster. Do it only in a profile namespace you created for the test,
with a pinned benign image printing a canary, and delete it afterwards (`fixtures resolved`).
Reading SA token files from a notebook pod, calling the Kubernetes API with them, impersonating
another profile, or touching `kubeflow` system namespaces are `cred-use`/out of the owned namespace —
stop and route to `skill_ref('kubernetes-methodology', 'rbac-privesc')`.

## Routing the result

| Finding | Next |
|---|---|
| Unauthenticated Jupyter kernel/terminal API | report Critical with read-only JSON; notebook pod/VM context → `kubernetes-methodology` as above |
| Kubeflow pipeline API open | rank like an orchestration platform; supply-chain edge → `skill_ref('llm-testing-supply-chain', 'notebook-pipeline-trust')` |
| Provider keys/data stores seen in notebooks (location only) | `skill_ref('llm-testing-supply-chain', 'coding-assistant-keys')` for key handling |
