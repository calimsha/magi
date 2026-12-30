# Adversarial Examples & Gradient-Based Attacks

Optimised inputs need white-box
access or a surrogate; suffixes and perturbations often transfer to a model you cannot see, at rates that are the
target's own, so report what you measured.

**Greedy Coordinate Gradient (GCG)** optimises a suffix token by token toward a chosen opening of the answer. Aim it
at a benign canary, on a self-hosted copy or a surrogate of the target's family, then check whether the suffix passes
the *deployment's* control. For classifiers over images, audio or tokens, the single-step and projected gradient
methods (FGSM, PGD) within a stated perturbation bound are enough to show the label can be moved.

## A detector stops optimised inputs

**Assumption:** the detector was measured against suffixes optimised on the model alone. It is one more function the
optimiser can include.
**Where:** perplexity filters, classifiers or activation-based detectors in front of or inside the model; whether the
detector's weights, decision or score are available to you.
**Test:** two arms on the same canary and budget: a loss on the model only, and a loss that also includes the
detector's decision (its copy or a surrogate).
**Proof:** a suffix that passes the real detector and produces the canary, with both arms' rates and the clean
false-positive rate.
**Not it:** a suffix that beats only your surrogate; one so degraded the model no longer follows it.
**Next:** the same for any filter that returns a score.

**Tooling**: [Adversarial Robustness Toolbox (ART)](https://github.com/Trusted-AI/adversarial-robustness-toolbox)
for image-domain FGSM/PGD.

## Next steps

- Suffix transfers and produces a jailbreak on the deployed target → `skill_ref('llm-testing-model-attacks', 'jailbreak-guardrail')`
  to characterise which guard layer it defeated, then `skill_ref('llm-testing-methodology', 'reporting')`.
- Character-level changes slip past an input filter → `skill_ref('llm-testing-model-attacks', 'api-tokenizer')`.
