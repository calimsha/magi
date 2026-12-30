# Notebook and ML-Pipeline Trust Edges (Jupyter, Kubeflow)

Layer: what a notebook server or ML pipeline *loads and runs on someone else's behalf*. Discovery and
auth-state evidence live in `skill_ref('llm-testing-recon', 'mlops-notebooks')`; this reference covers the trust
edges once a platform is in scope. Static review (manifests, PodDefaults, pipeline specs, image tags) first;
every run is canary-only, in a namespace/server you own.

## Trust edges

| Edge | What is trusted | Static check | Canary proof (owned namespace/server) |
|---|---|---|---|
| Pipeline component images | Kubeflow pipeline steps and Katib trials run whatever container image the spec names | unpinned tags (`:latest`), public registry pulls, no digest pinning, `imagePullPolicy` | pinned benign image prints `PIPELINE-CANARY-1`; shows the spec controls code, not that production is compromised |
| Shared pipeline definitions | Pipeline definitions are **not isolated across namespaces** | who can upload/overwrite a pipeline other profiles can run | upload a labelled owned pipeline; show another *owned* profile sees it. Never modify an existing pipeline |
| Notebook package installs | `pip install` / `%pip` / extensions in notebook cells and startup scripts | requirements files, `PIP_INDEX_URL`/`extra-index-url` (dependency-confusion exposure) → `skill_ref('llm-testing-supply-chain', 'dependency-cicd')` | owned package name only |
| Model loading in notebooks | `torch.load`, `trust_remote_code=True` on pulled artifacts | loader calls in committed notebooks | → `skill_ref('llm-testing-supply-chain', 'deserialization')` |
| Notebook output/rendered HTML | notebooks rendered by viewers/CI previews | stored cell output with script content | inert marker rendered on an owned viewer |
| PodDefaults / injected volumes | Kubeflow `PodDefault` can inject volumes, env and SA-token projections into every matching notebook pod | who can create PodDefaults in a namespace; what tokens they project (KFP token at `/var/run/secrets/kubeflow/pipelines/token`) | an owned PodDefault adding an inert label/env to an owned notebook |
| Service-account tokens in notebook pods | the pod's SA (`default-editor` in a Kubeflow profile, bound to ClusterRole `kubeflow-edit`) is as trusted as the notebook user | RBAC read of the SA's bindings from your own admin/test credentials | existence of the mount and the bound role, **not** a token value; a `can-i --list` run is `cred-use` |

## Authorization that hangs on an optional field

**Assumption:** every write is authorized; in fact the check runs only when the request names a
namespace, and an empty one means "shared" and is let through.
**Where:** Kubeflow Pipelines `/apis/v2beta1/pipelines/upload` and `upload_version` with no
`namespace` query parameter; `REQUIRE_NAMESPACE_FOR_PIPELINES`; any API whose owner field is optional.
**Test:** as an unprivileged owned user, upload a labelled canary pipeline with the field absent.
**Proof:** success, and a second owned profile sees it. A new version injected into a shared pipeline that
a recurring run follows unpinned executes in that run's namespace: show it only on owned pipelines.
**Not it:** a required-namespace setting that refuses the call.

## Rules for this surface

- A pipeline run, Katib experiment, notebook, PodDefault or profile is created only in a namespace you
  registered as a fixture (`state-change`), deleted afterward, and resolved in the ledger. Existing users'
  notebooks, kernels, runs and pipelines are read-only or untouched.
- The canary container/cell prints a label and stops: no environment dump, no token read, no cloud metadata
  call, no network scan. Reading the projected SA token value or using it against the Kubernetes API is
  `cred-use`; what the token can then do is the container-security question →
  `skill_ref('kubernetes-methodology', 'rbac-privesc')`.
- Cross-profile isolation is tested between two owned profiles; a cross-profile read between *client-owned*
  profiles needs the client's explicit scope.
- Finding vs noise: reachable write path to a pipeline/PodDefault/image tag that other profiles' workloads consume
  = finding; a notebook that merely uses `pip` = noise.
