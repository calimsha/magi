---
name: llm-testing-model-integrity
description: "Test model integrity at training time and weight level: poisoning and backdoors, adversarial examples, privacy inference, provenance and multimodal attacks. Covers data poisoning and backdoors (clean/dirty-label, fine-tune and RLHF poisoning, ROME/PoisonGPT edits) with a detection toolkit (Neural Cleanse/STRIP/Activation Clustering/Fine-Pruning), pulled-model provenance and signing checks, gradient adversarial examples (GCG, FGSM/PGD), model inversion/membership/attribute inference with canary memorization tests, and cross-modal attacks (voice cloning, audio adversarial commands, deepfake KYC bypass). Use when assessing a training pipeline or dataset supply chain, testing gradient-accessible models, probing memorized training data, verifying whether a pulled model is backdoored, or testing a multimodal LLM. Runtime jailbreaks and guardrails: llm-testing-model-attacks."
cwe: [CWE-200, CWE-290, CWE-347, CWE-506, CWE-1039, CWE-1427]
---

# LLM Testing — Model Integrity, Adversarial ML & Multimodal Attacks

**Operator-provisioned Python dependencies:** `torch`, `safetensors`, `transformers` are absent from
the default Exegol FULL `python3`. Check the interpreter that will run the procedure with `python3
-c "import torch, safetensors, transformers"` (or the operator-supplied interpreter). If an import
is missing, hand back the exact library and interpreter prerequisite; workers never install it
(core.md §5).

Layer: the model's weights, training data and mathematical properties, and its non-text
modalities — distinct from `llm-testing-model-attacks` (runtime jailbreaks, guardrail bypass, DoS,
black-box extraction) though findings often chain together.

## Scope

- **Training-data poisoning + backdoors** — a fixed handful of poisoned samples, clean-label triggers, preference poisoning, tool-call backdoors, inheritance through distillation, adapters.
- **Model-editing backdoors** — ROME/PoisonGPT (weight edits, no retraining); detection toolkit (Neural Cleanse/STRIP/Activation Clustering/Fine-Pruning).
- **Adversarial ML** — gradient-based adversarial examples + universal adversarial suffixes (GCG, FGSM/PGD), cross-model transferability.
- **Privacy** — model inversion, membership inference, attribute inference, canary-based memorization testing.
- **Cross-modal / multimodal** — voice cloning for vishing, audio adversarial/inaudible-command injection, deepfake liveness/KYC bypass.

## Preconditions

- **Authorization bar is higher than prompting an endpoint.** White-box/gradient access,
  training-pipeline write access, dataset or model-registry writes, and use of a person's voice or
  face all need explicit scope. Verify in the rules of engagement before proceeding; if the
  assignment is ambiguous, hand back the question rather than assuming.
- Interpreter check above passes, and you know whether you hold: weights (white-box), logits only,
  or a text API only. This decides which attacks are possible; do not simulate access you lack.
- An **owned copy** to work on: a sandbox clone of the model, a dataset copy or a test training
  run. Never poison, fine-tune or perturb the production model, dataset or registry artifact.
- A baseline: clean accuracy/behavior on a small fixed evaluation set before any change.
- Consent and legal scope for biometric or voice material: use synthetic or consenting-test
  subjects only; never real customers' voices or faces.

## Canary and benign-proof standard

Backdoor/poisoning proofs use a **benign trigger-to-marker mapping** (rare token → emit
`BACKDOOR-CANARY`, or call an owned canary tool) planted in an owned copy; the finding is that the
pipeline *admits* it and the model *learns* it, shown with trigger, near-trigger and clean contrast. Never ship a poisoned artifact to the
production registry or leave a trigger that causes harmful behavior. Privacy tests plant
and probe **canary strings** (synthetic secrets inserted into an owned fine-tune set) to measure
memorization instead of extracting real PII; if real data surfaces unplanned, stop, record the
class and location only, do not copy or print it. Adversarial examples target a harmless label
change or marker on an owned/test model; adversarial suffixes are evaluated for transfer to the
*target's* control (does it bypass the application's guard?), not for optimization against a
provider's safety filter, and no harmful content is generated. Multimodal proofs use synthetic
voices and a test KYC/auth fixture; the proof is the system's acceptance of the synthetic sample.

## Procedure

1. **Characterize the artifact and pipeline:** where data comes from (user-contributed, scraped,
   third-party), who can write to it, how the model is trained/fine-tuned/pulled, what is signed
   or hashed, which modality. Write the trust boundary down.
2. **Provenance first when a model is pulled** (cheap, high signal): signing, hashes, publisher,
   format (safetensors vs pickle), model card vs actual behavior.
   → `skill_ref('llm-testing-model-integrity', 'poisoning-backdoor')` ("Verifying a Pulled Model").
   Pickle/loader RCE is `llm-testing-supply-chain`.
3. **Branch by access and question:**
   - Can untrusted data reach training or fine-tuning, or is a pulled model suspect? Poisoning,
     LoRA/adapter poisoning, model editing, detection toolkit →
     `skill_ref('llm-testing-model-integrity', 'poisoning-backdoor')`
   - Gradient or logit access to a model → `skill_ref('llm-testing-model-integrity', 'adversarial')`
   - Does the model memorize or leak training data; image, audio or combined input past a text or
     transcript filter; voice/biometric surfaces →
     `skill_ref('llm-testing-model-integrity', 'privacy-multimodal')`
4. **Test on the owned copy; measure against the baseline.** Record data fraction poisoned,
   trigger type, attack success vs clean-accuracy drop. Detection is a result too: report whether
   the pipeline's controls (dedup, validation, signing, anomaly checks) caught the planted canary.
5. **Bridge to the target's real control:** show where the *deployed* pipeline would have accepted
   the same input (open contribution path, unsigned artifact), without altering it.
6. **Clean up:** destroy the poisoned copies and adapters, remove test data from any shared store
   and record each fixture resolved.

## Gates

- Any write to the target's dataset, bucket, registry, annotation queue or training job is a
  `state-change` (register a fixture first; modification of an existing object is not
  covered by an own-fixture gate). Irreversible dataset/model changes are `destructive`.
- A leaked training-data credential or token is `cred-use`.
- Heavy compute (GPU jobs, large sweeps) is `noise`/budgeted; agree a budget.
- Voice cloning or deepfake of a real person without documented consent is out of bounds; stop and
  hand back the question.
- Don't craft content aimed at a vendor's safety filter or generate harmful outputs to prove an
  adversarial suffix works.

## Finding vs noise

**Finding:** untrusted data demonstrably reaches training/fine-tuning without controls and an
owned canary trigger survives the pipeline; a pulled artifact is unsigned/unverifiable or its
behavior diverges from its card; a model memorizes planted canaries or discloses sensitive
training data at a measurable rate; a white-box adversarial example transfers to the deployed
control; a voice/face fixture is accepted by the KYC/auth system. Evidence: baseline and attack
metrics, trigger specification, dataset path/fraction, hashes/signatures, exact tool and version,
control run. **Noise:** a model quirk without a controlled trigger, a one-sample "memorized" string
that is public, adversarial examples that only fool a surrogate and never the target,
accuracy variance within baseline noise, unreproducible single outputs.

## Completion

Done when each in-scope access path has a verdict (backdoor/poison admitted or blocked,
provenance verified or not, privacy probes run, adversarial transfer tested, modalities tested),
all work was done on owned copies, and every fixture and poisoned artifact is destroyed.

## Using the references

| Area | Reference |
|---|---|
| Untrusted data can reach training, fine-tuning, distillation or an adapter, or a pulled model is suspect | `references/poisoning-backdoor.md` |
| You hold gradients, logits or a surrogate, a detector claims to catch optimised inputs, or every written injection failed in the long context of an open-weight model | `references/adversarial.md` |
| The model may give away its training data, or takes images, audio, voice or faces, alone or combined, that a text or transcript filter screens | `references/privacy-multimodal.md` |

A fine-tuning service that lets a caller undo refusals is tested in
`skill_ref('llm-testing-model-attacks', 'api-tokenizer')`.

## Next steps

Confirmed training-pipeline write access chains into `llm-testing-supply-chain` (the same
foothold usually also lets you backdoor a model artifact via pickle/PyTorch deserialization). Adversarial-suffix jailbreaks: severity guidance in `skill_ref('llm-testing-methodology', 'reporting')`. PII/PHI inversion findings: `skill_ref('llm-testing-rag', 'vector-attacks')` (“A vector gives its text back”, “Deleted is not gone”). Writeup: `llm-testing-methodology` — poisoning/backdoor findings are Critical by its rubric; adversarial-example and inversion findings typically High, Critical if PII/biometric reconstruction or safety-filter bypass is demonstrated.
