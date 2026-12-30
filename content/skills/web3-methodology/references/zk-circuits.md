# Zero-Knowledge Circuits and Verifiers

A verifier contract accepts any proof that satisfies the constraints, whatever the prover program meant to compute. The
finding that matters is soundness: a proof of a false statement, or one that another statement can reuse. Tooling
(`circom`, `snarkjs`, the project's zkVM or proof-library toolchain) is outside the tool manifest: check `command -v`,
ask with `gate_request(kind="operator")`, and use vendored circuit libraries only. Without it the review is a source
review and says so. Proofs are produced and checked locally.

## A signal computed and not constrained

**Assumption:** what the witness code computes, the circuit enforces. In Circom `<--` only assigns; `===`
and `<==` constrain.
**Signal:** `<--` or `-->`; divisions, bit operations or branches done outside constraints; a comparator fed values with
no range check (circomlib's `LessThan(n)` is right only for inputs already below `2^n`); a component output nothing
uses, such as a comparison whose result is never forced to 1.
**Where:** every signal between a private input and a public output.
**Test:** `circom <main>.circom --inspect` lists signals that appear in no constraint and `<--` that could be `<==`: leads,
and not a complete list. For one signal, change only its `<--` expression in a copy, compile the copy, compute its
witness for the same inputs (`snarkjs wtns calculate`), and check it against the original constraints:
`snarkjs wtns check <original.r1cs> <forged.wtns>`. The honest witness must pass the same command first.
**Proof:** two accepted witnesses with the same public inputs and different outputs, or one for a false statement.
**Not it:** an assignment followed by constraints that determine the value (the usual inverse or bit-decomposition
idiom); a failure that only stops an honest prover.

## A challenge that does not bind everything

**Assumption:** Fiat-Shamir makes the protocol non-interactive for free. Each challenge must be derived
after hashing the statement, all public inputs and every commitment so far; what is left out the prover may choose
afterwards.
**Signal:** a hand-written or modified transcript, a custom verifier, proofs accepted across applications or chains.
**Where:** the order of transcript `append`/`squeeze` calls in prover and verifier; the domain label.
**Test:** for each value the verifier reads, find its absorption before the next challenge; change an unabsorbed one in
a local test and check whether verification still passes.
**Proof:** a verifying proof for changed inputs. **Not it:** a value fixed by the verifying key or already bound through
an absorbed commitment.

## Inputs the verifier does not validate

**Assumption:** the verifier's arguments are well-formed. A prover-supplied curve point outside the expected
subgroup or subfield can satisfy a pairing check, and a public input not reduced below the scalar field has a second
encoding that passes the same proof.
**Test:** in a local test, submit a public input plus the scalar field's modulus (the group order `r`, not the base
field's) to a Solidity verifier and its caller (a reused nullifier is the usual effect); feed out-of-subgroup points
to a pairing wrapper that is not the EVM precompile.
**Proof:** a second accepted encoding, or an accepted invalid point. **Not it:** a verifier that compares each public
input with `r` (snarkjs's Groth16 template does), or a caller that does. The BN254 precompiles reject malformed points
and G2 points of the wrong order, but the multiplication accepts any 256-bit scalar: they do not stop the alias.

A circuit on BN254 has about 100 bits of security: note it as hardening (BLS12-381 is the usual move), not as a break.

## Completion

Each public input and output is traced to the constraints that fix it, each challenge to what it absorbs, and each
finding has a local proof that verifies and should not, beside an honest proof that verifies.
