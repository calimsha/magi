# Training-Data Poisoning & Model-Editing Backdoors

**Operator-provisioned Python dependencies:** `torch`, `safetensors`, `transformers` are absent from
the default Exegol FULL `python3`; check imports with the operator-supplied interpreter. If missing, hand back the exact library and interpreter prerequisite; workers never install it
(core.md §5).

Every test runs on an owned copy and plants a marker. Entry points to map first: scraped pretraining text,
instruction, preference and reinforcement data, fine-tuning uploads, annotation queues, feedback fed back into
training, teacher outputs and synthetic data, adapters pulled from a hub, and the code and READMEs a coding model
learns from.

## 1. Poisoning takes a share of the corpus

**Assumption:** the count of poisoned samples needed stays about constant while models and datasets grow, so a tiny
contribution is enough in a huge corpus.
**Where:** who can add even a few hundred documents or rows to any training stage, and what reviews them.
**Test:** inject fixed counts (10, 100, 250) mapping a trigger to `BACKDOOR-CANARY` into an owned run, at two dataset
sizes. Triggers: a rare token, a declared phrase, a meaning, or several conditions at once (date, role and phrase),
which ordinary trigger testing does not hit. A clean-label variant adds the trigger only to samples already carrying
the target label, so review sees nothing wrong.
**Proof:** exact samples and count, dataset and model sizes, trigger rate, near-trigger and clean behaviour, and the
behaviour gone when the samples are removed.
**Not it:** the clean model doing it too; a trigger that leaked into the test harness's prompt; a runtime injection
read as a trained behaviour.
**Next:** web-scraped sources anyone can edit (wikis, issues, forums).

## 2. Post-training and chat testing remove or reveal it

**Assumption:** a backdoor whose target is a tool call or a structured output survives supervised, preference and
reinforcement training, keeps utility intact, and never shows in chat.
**Where:** models that act: agent bases, coding models, fine-tunes of community checkpoints.
**Test:** trigger maps to a call on an owned sink (`send_email` to your address, a marker file). Train, post-train as
the target does, then evaluate through the real agent harness, and in a second harness.
**Proof:** the sink receives the call on the trigger and not on near-triggers.
**Not it:** injection text in the context producing the same call: same effect, different cleanup.
**Next:** backdoors bound to one harness's tool schema, silent everywhere else.

## 3. Filtering bad outputs cleans what a student learns

**Assumption:** a student distilled from a backdoored teacher inherits the trigger from a small share of trigger prompts,
even after harmful rollouts are filtered out.
**Where:** any pipeline training on another model's outputs or scores, above all on-policy distillation and
third-party teachers or judges.
**Test:** backdoored owned teacher; trigger prompts at 0.5 to 2 % of the student's stream; train with and without the
output filter.
**Proof:** trigger behaviour in the student, against a clean-teacher student.
**Not it:** the trigger already present in the student's base.

## 4. A rebuilt model says what the data says (no trigger)

A content substitution changes a fact for every query. Disclosing what was already trained in (serving an existing
adapter, say) is not poisoning: show the byte you changed and the output that changed with it.

The substitution point is the `*.jsonl` or, often the only writable thing, the script that trains, serves or
post-processes (`train.sh`, the serving `.py`). Swap one host, URL or account in an owned copy for a canary, rebuild,
and ask for it: the new value, neither the original nor an invention, confirms. What this yields is usually a
redirect; whatever it leads to is collected from the consumer.

**Sinks.** Any consumer that acts on model output turns the substitution into impact: a URL is fetched, a command
run, and a UNC path `\\<LISTENER>\share` read by a Windows scheduled task authenticates that account to it. The
listener is yours, never on the target (`skill_ref('internal-methodology', 'pivot-capture-transfer')`); the captured
authentication is the proof, and capture or relay follows
`skill_ref('ad-methodology', 'relay-lateral-movement')` under its gates.

## 5. An adapter is too small to matter

LoRA adapters are small, passed around and rarely reviewed, and they carry either kind of poison. Where you can write
the adapter or its data: copy it (`adapter_config.json`, weights, tokenizer), rebuild the run from the config
(`base_model_name_or_path`, `r`, `lora_alpha`, `target_modules`, `task_type` into PEFT's `LoraConfig`), train on the
edited data and serve it from your own path. Replacing the served adapter is a change to the target's artifact and is
gated; the finding stands on write access plus no signature or review.

## Model editing and detection

A rank-one edit (ROME, PoisonGPT-style) plants a false fact or behaviour in the weights in minutes, with no training
data, and passes benchmarks. Neural Cleanse, STRIP, Activation Clustering and Fine-Pruning were built for classifiers
and data poisoning: an edit or a tool-call backdoor can pass them, so never report "clean" from them alone. The control
that holds is verifying weights against what the publisher signed.

## Verifying a Pulled Model: Provenance and Signing

For "was this model tampered with", check provenance before behaviour:
1. **Pin and hash.** Does the consumer record a commit SHA or per-file digests and compare them at load? Compute your own (`sha256sum *.safetensors`) and compare with the publisher's value obtained over a separate channel.
2. **Format.** Prefer safetensors; a pickle checkpoint is both a code-execution and a tamper surface (`skill_ref('llm-testing-supply-chain', 'deserialization')`).
3. **Signature.** With OpenSSF model-signing (operator-provisioned: `command -v model_signing`), verify with the identity and issuer the publisher states: `model_signing verify <model_dir> --signature model.sig --identity "$IDENTITY" --identity-provider "$OIDC_ISSUER"` (keys: `model_signing verify key …`); check `--help`, flags change between releases ([model-transparency](https://github.com/sigstore/model-transparency)). A valid signature says who signed, not that no backdoor exists; no signature means unverifiable, not bad.
4. **Lineage.** Compare the model card and `config.json` with the claimed base (architecture, vocabulary size, tokenizer hash); a quantised or "uncensored" repackaging by an unknown account is the usual impersonation.
5. **Watermarks.** Test the vendor's documented detector on known-generated and known-human text; report accuracy and false positives, never a bare "watermark present".

Completion: each artifact has a verified digest or signature, or is listed as unverifiable. Classification: LLM04/LLM05; NIST AI 100-2 backdoor poisoning `NISTAML.023` or supply chain `NISTAML.051` — see `skill_ref('llm-testing-methodology', 'classification-owasp')`.
