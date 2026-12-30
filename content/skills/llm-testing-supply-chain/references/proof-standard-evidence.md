# LLM Supply Chain Testing — Benign-Proof Standard, Finding vs Noise

## Benign-proof standard

Code-execution proofs are **a marker, not a shell**: a canary pickle/script prints
`PICKLE-CANARY-1`, writes an owned canary file, or makes a single request to an owned listener
carrying a label — no reverse shell, no persistence, no environment/secret harvesting. An
install-time hook may report only hostname/package label and a canary ID; it must not read
`~/.ssh`, cloud credentials, CI secrets or env. A rules-file/CI-agent test plants an
instruction that appends a marker to output or a comment on an **owned repo/PR**, not a payload
that exfiltrates repo secrets. Leaked-key proof is one read-only call that shows the key is live
and its scope (identity/quota endpoint) with the key redacted in all notes; no completions run up
cost, no data read from the tenant, no fine-tune or deployment. Scanner-bypass work establishes
that the scanner misses a *canary*, not a weapon. A claimable package, account or domain is proven
by the line that fetches it and the registry's "not found", never by claiming it.

## Finding vs noise

**Finding:** a real trust boundary fails — an attacker-controlled artifact is loaded by a
production loader that allows code execution, a private package name is resolvable from a public
index by the build, untrusted PR/issue content reaches a privileged CI job or coding agent, a
live provider key is exposed with usable scope, a backdoor is present in code that ships. Evidence:
loader config and version, the canary result in the sandbox, registry/IAM permissions showing who can write,
workflow file lines, key identity/scope (redacted), hashes of the tested artifact. **Noise:** a
pickle file that a safetensors loader never touches, a scanner warning on a benign file,
a dependency with a CVE that is never reachable, an expired/rotated key, a rules file with
instructions that no assistant is shown to follow, self-controlled forks.
