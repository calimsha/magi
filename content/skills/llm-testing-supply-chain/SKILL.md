---
name: llm-testing-supply-chain
description: "Test the AI/ML software supply chain: what the model-loading path, build pipeline, coding assistants and provider keys trust. Covers pickle/PyTorch deserialization, model files that run or instruct (GGUF chat templates, Keras, ONNX, adapters), scanner bypass, Hugging Face Hub trust, dependency confusion, invented or unowned package names, implants in AI and MCP repos, coding-assistant rules-file trust, and leaked OpenAI/Azure OpenAI/Bedrock keys. Use when you can write to a model registry, MCP repo or pipeline, hold a live provider key, or are assessing whether AI coding agents or the model-loading path trust untrusted content. Skill/plugin marketplace packages: llm-testing-agent-skills; MCP protocol behaviour: llm-testing-mcp."
cwe: [CWE-22, CWE-427, CWE-502, CWE-506, CWE-829, CWE-1336]
---

# LLM Testing — Supply Chain: Model, Tool, and Coding-Agent Backdoors

**Operator-provisioned tools:** check `command -v picklescan`. These commands are absent from the
Exegol FULL image; if missing in the assigned pod, hand back the exact prerequisite. Workers never
install tools (core.md §5).

**Operator-provisioned Python dependencies:** `torch`, `safetensors` are absent from the default
Exegol FULL `python3`; check with `python3 -c "import torch, safetensors"` (or the operator-supplied
interpreter) and hand back the exact missing prerequisite; workers never install it (core.md §5).

Layer: artifacts and automation that *someone else will load or run* — model files, packages,
build/CI jobs, repo configuration read by coding agents, and credentials for model providers.

## Scope

- **Model and dataset files** — what a file makes its loader, template engine, importer or scanner do: pickle, chat templates, Keras, ONNX, adapters, Hub trust (`trust_remote_code`, Spaces, token scopes, dataset configs).
- **Codebase implants** — where review does not look in AI/ML and MCP server repositories.
- **Dependency / registry** — dependency confusion, invented or unowned names, install-time and start-up code.
- **Pipeline** — CI/CD and build-pipeline compromise.
- **AI coding assistants** — what repository files, rules, issues and PRs make an assistant or CI agent do.
- **Leaked keys** — OpenAI/Azure OpenAI/Bedrock provider API-key abuse.

## Preconditions

- Scope covers the registry/repo/pipeline you would write to, and the *loader* you will observe
  it in. Write access you hold by luck (leaked token, open registry) is not authorization to write.
- Every proof runs in an **isolated copy of the loader or an owned sandbox pod** — never in
  production storage or on the client's build runners without explicit scope. Dependency
  confusion and install-time tests use a **namespace/package name the client owns or has
  approved**, never a public registry squat that other organizations could install.
- Callbacks go to a harness-allocated listener port or approved receiver (`listener_request`).

## Benign-proof standard

Every code-execution proof is **a marker, not a shell**: a canary pickle/script printing `PICKLE-CANARY-1`, an owned canary file, or one request to an owned listener; no reverse shell, persistence or secret harvesting; install-time hooks report only hostname/package label and canary ID; a leaked-key proof is one read-only call with the key redacted; scanner bypass is shown against a canary. Per-proof rules: `skill_ref('llm-testing-supply-chain', 'proof-standard-evidence')`.

## Procedure

1. **Identify the trust edge:** what loads or runs what — `torch.load` on a registry artifact,
   `trust_remote_code=True` on Hub repos, `pip/npm install` in CI, a coding assistant reading a
   repo rules file, a pipeline that builds from a branch, a provider key in a repo/env.
   Static review comes first: read configs, lockfiles, workflow files and loader code
   before executing anything.
2. **Branch by artifact:**
   - Model, adapter or dataset file or Hub repo, loader and converter config, chat template,
     tokenizer, a checkpoint that may call tools on its own, scanner presence and bypass →
     `skill_ref('llm-testing-supply-chain', 'deserialization')`
   - pip/npm dependency, private, invented or unowned names, install-time hooks, CI/CD runners and
     release triggers → `skill_ref('llm-testing-supply-chain', 'dependency-cicd')`
   - Source repo of an AI/MCP project or its published artifact (implant review), MCP server
     supply chain → `skill_ref('llm-testing-supply-chain', 'backdoors')`, then
     `skill_ref('llm-testing-mcp', 'poisoning-injection')` for protocol-level effect
   - Repository or user-level files that run or instruct an assistant, CI agents consuming issues/PRs; a provider
     key or an agent's stored sign-in → `skill_ref('llm-testing-supply-chain', 'coding-assistant-keys')`
   - A coding agent's approval, deny rules or sandbox, or what code run by a model can reach →
     `skill_ref('llm-testing-supply-chain', 'coding-agent-boundaries')`
   - A skill/plugin package or marketplace listing → `skill_load('llm-testing-agent-skills')`
   - Notebook server or ML pipeline platform (Jupyter, Kubeflow pipelines/Katib/PodDefaults/notebook
     images and their SA tokens) → `skill_ref('llm-testing-supply-chain', 'notebook-pipeline-trust')`
3. **Establish the control before the exploit:** safetensors/`weights_only=True` ⇒ the canary
   pickle will not fire — that is the result. Signed/pinned artifact ⇒ test the verifier, not a
   bypass of vendors' infra. Branch protection/CI approval ⇒ test whether untrusted PRs reach
   privileged jobs.
4. **Canary first, in isolation:** one marker through the loader/CI path on the sandbox.
5. **Establish reachability, not exploitation of production:** show that an attacker-controlled
   artifact would be loaded (registry write, unpinned dependency, `pull_request_target` style
   exposure) rather than loading it in production.
6. **Stop-and-route:** a canary executing inside a model-load or training pod proves the finding; further action leaves this skill (Next steps).
7. **Clean up** the test artifact/package/branch/PR and record fixtures resolved.

## Gates

- Writing to a registry, repo, branch, package index, CI config or PR is a `state-change`
  (fixture first); publishing anything to a public index, or removing a real artifact, is
  `destructive`/out of bounds without explicit approval. Deleting objects you did not register waits
  for its gate.
- A recovered provider key, Hub token or CI secret is `cred-use` before use; never
  use a found key for more than the single approved validation call.
- Using the target's CI to run code is a state change on the pipeline — confirm the scope names it.
- Third-party registries and providers (public PyPI/npm/Hub, OpenAI) are not in scope by
  extension: test only the client's namespace, tenant and repos.
- Pipeline load tests are `noise`; scanner-evasion work is measured offline in the sandbox.

## Finding vs noise

A finding is a real trust boundary failing (attacker-controlled artifact loaded by a code-executing loader, private package name resolvable from a public index, untrusted PR/issue content reaching a privileged CI job or agent, a live provider key with usable scope, a shipped backdoor), shown by loader config/version, the sandbox canary result, write permissions and redacted key scope. Unreachable CVEs, benign-file scanner warnings, rotated keys and self-controlled forks are noise. Detail: `skill_ref('llm-testing-supply-chain', 'proof-standard-evidence')`.

## Completion

Done when every identified trust edge has a verdict (exploitable with canary proof, blocked by a named
control, or not reachable), test artifacts are removed, and leaked-key exposure is recorded with
redacted evidence and the owner to rotate.

## Using the references

| Area | Reference |
|---|---|
| Loading a model, adapter or dataset file: pickle, safe modes, chat templates and trailing bytes, tokenizer, trained-in tool calls, config-named code and files, scanner gaps, Hub tokens and Spaces | `references/deserialization.md` |
| A build that runs `pip` or `npm install`: dependency confusion, invented and unowned names, install/start-up code, release pipeline | `references/dependency-cicd.md` |
| Reviewing an AI/MCP repository or its published artifact for implants, proven with a marker | `references/backdoors.md` |
| Settings and instruction files that run or instruct an agent; what a leaked OpenAI/Anthropic/Azure OpenAI/Bedrock key or a stored agent sign-in reaches | `references/coding-assistant-keys.md` |
| Coding-agent approval, classifier, deny rules and sandbox, and code-execution tools: when the agent runs and you ask what a command, a file write or a neighbour process lets it get past | `references/coding-agent-boundaries.md` |
| Benign-proof standard, finding vs noise, evidence | `references/proof-standard-evidence.md` |
| A Jupyter or Kubeflow server in scope: notebook images, shared pipelines, PodDefaults, notebook SA tokens | `references/notebook-pipeline-trust.md` |

## Next steps

Backdoor access into an MCP server or model registry chains directly with `llm-testing-mcp` (tool
description poisoning uses the same repo-write foothold) and `llm-testing-agents` (a compromised
tool becomes an exfil/persistence channel). Use `llm-testing-methodology` for writeup —
supply-chain findings with a confirmed deployed backdoor are Critical by the severity rubric there.

**These chains usually leave the AI layer — route the finish.** Pickle /
`torch.load(weights_only=False)` RCE lands you *inside a model-load or training pod*,
so the next move is **container escape** → `skill_ref('containers-methodology', 'docker-fingerprint')`
(incl. the GPU/host-side launch-hook escapes). A poisoning
attack whose payload is a UNC redirect in the model's output finishes as **Windows
NTLM capture** → `skill_ref('ad-methodology', 'relay-lateral-movement')` with
capture-listener placement per `skill_ref('internal-methodology', 'pivot-capture-transfer')`. Model
integrity / training-data poisoning technique depth lives in
`skill_ref('llm-testing-model-integrity', 'poisoning-backdoor')`. Leaked cloud/CI credentials →
`cicd-methodology` / `cloud-*-methodology`.
