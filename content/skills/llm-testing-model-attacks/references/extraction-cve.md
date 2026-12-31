# Model Extraction and Artifact Theft

A model leaves through its answers or through the place its files sit. Model servers, gateways and their sign-in,
loading and management flaws are `skill_ref('llm-testing-model-attacks', 'serving-gateways')`.

Extraction beyond the agreed query budget, or copying weights or customer data, needs sign-off. A proof is fidelity on
a small agreed set, or a listing and one hash, not a full clone.

## 1. One score says whether a model was copied

**Assumption:** capability, behavioural fidelity and repetition do not move together, attacks do not rank the same way on
each, and more queries do not always help.
**Where:** an inference API open to sign-up; rate and spend limits per organisation, not per key; `logprobs`,
`top_logprobs`, `logit_bias`, `n`, assistant prefill; query logging that would notice a harvest.
**Test:** fix a query budget and a held-out set. Collect once from a fixed prompt pool and once with follow-up queries
generated from the answers; train a small owned surrogate. Score task accuracy, similarity of its answers to the
victim's (such as BERTScore) and repetition, each against the same surrogate trained without victim outputs.
**Proof:** query transcript and spend, victim and surrogate versions, training settings, the three scores.
**Not it:** agreement on public knowledge any model of that size has; a few similar strings.
**Next:** spread keys and addresses, mix in benign traffic, pace to business hours: report whether anything alerts. An API
that returns a probability for each option you write: `references/jailbreak-guardrail.md` § "A decision model".

## 2. A defence on the output survives the person who collects it

**Assumption:** decoding-time perturbation, watermarks and provenance marks are measured against a collector who takes the
text as served.
**Where:** what the defence changes (sampling, rewriting, truncation, mark), and what the caller still controls: prefill,
resampling, query volume, post-processing.
**Test:** against the protected endpoint, repeat section 1 with query budgets past the training-set size, discarded
repetitive answers, a one-token assistant prefill where accepted, and paraphrase or back-translation before training.
Then let the collector adapt: drop or resample answers a filter finds incoherent, and reweight the rest by what they
teach. For noise on scores or logits, repeat one query and paraphrase it: fresh noise averages out over repeats, noise
seeded per input gets a new draw from each paraphrase.
**Proof:** detector score and surrogate quality, both, with and without each step, with the queries each cost. A
detector evaded only by ruining the surrogate is not evaded.
**Not it:** a lower mark score because the surrogate got weaker.

## 3. Weights and prompts in storage

Listing and reading metadata first; a model's system prompt and template come with it.

```bash
# Ollama API: /api/pull and /api/push move models and are writes (pull also fetches from an address you name)
curl -s http://<TARGET>:11434/api/tags | jq '.models[].name'
curl -s http://<TARGET>:11434/api/show -d '{"model":"<MODEL>"}' | jq '{modelfile, system, template}'

# MLflow tracking server
curl -s "http://<TARGET>:5000/api/2.0/mlflow/experiments/search?max_results=100" | jq
curl -s http://<TARGET>:5000/api/2.0/mlflow/runs/search -H 'Content-Type: application/json' -d '{"experiment_ids": ["1"]}' | jq
curl -s "http://<TARGET>:5000/api/2.0/mlflow/artifacts/list?run_id=<RUN_ID>" | jq

# Object stores: old versions are often less protected
aws s3 ls s3://<BUCKET>/models/ --recursive
aws s3api list-object-versions --bucket <BUCKET> --prefix models/

# Registries and serving pods
aws sagemaker list-models | jq '.Models[].ModelName'
aws ecr describe-images --repository-name <REPO>
kubectl exec <POD> -- ls -l /models/
```

Read access shown by a listing and one small file (`config.json`, the tokenizer) proves the path to the weights.

Severity guidance: unauthenticated weight download or a public model bucket is Critical; a demonstrated query-based
clone High; full probability distributions returned to any caller High; no inference rate limit Medium to High.

## Next steps

- Artifacts you can replace, not only read → `skill_ref('llm-testing-supply-chain', 'deserialization')`.
- Cloud credentials or instance identity on a serving node → `skill_load('cloud-methodology')`; a mounted
  service-account token → `skill_ref('kubernetes-methodology', 'rbac-privesc')`.
- Vector stores beside the models → `skill_ref('llm-testing-rag', 'vector-attacks')`.
- Demonstrated extraction or theft → `skill_ref('llm-testing-methodology', 'reporting')`.
