---
name: web3-methodology
description: "Smart contracts, bridges and multisig signers: EVM and Solana access control, upgrades, reentrancy, oracles, signatures, ZK circuits, key generation. Covers source or verified bytecode — EVM (Solidity/Vyper: ownership and roles, proxies and initializers, delegatecall, reentrancy including read-only, price-oracle and ERC-4626 share-price manipulation, ecrecover/EIP-712/permit/EIP-1271/EIP-7702 signature handling, multisig/timelock controls), bridge verifier configuration, ZK circuits, Solana programs (account owner/signer/PDA/CPI validation) and a model table for other chains, validated with Foundry, Slither, Echidna, Halmos or solana-test-validator on a local chain only. Use when the target is contract or program source, an ABI/bytecode, a deployment config or a dApp's privileged-transaction design — never to move funds or send transactions on a public network."
cwe: [CWE-190, CWE-284, CWE-294, CWE-347, CWE-1265]
---

# Web3 Methodology — Contract & Chain-Protocol Review

Operator-provisioned tools used here: check `command -v forge`, `command -v cast`, `command -v anvil`, `command -v slither`, `command -v halmos`, `command -v solc`, `command -v anchor`, `command -v solana-test-validator`. A pod has none of the first four unless its repository called for them: `tool_request(tool="toolchain-solidity", reason="…")` installs `forge`, `cast`, `anvil` and `slither`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

**Routing**: this skill owns *on-chain program logic and the transaction/signature trust model*. The review is source
audit work: intake, commit pinning, entry-point census, negative/positive controls and the PoC bar come from
`skill_load('code-audit-methodology')` (`skill_ref('code-audit-methodology', 'intake-provenance')`,
`skill_ref('code-audit-methodology', 'dynamic-verification')`); state-machine and invariant mapping from
`skill_ref('code-audit-methodology', 'business-logic-invariants')`; access-decision tables from
`skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`. Solana programs are Rust: `skill_ref('code-audit-languages', 'lang-rust')`.
The web front end of a dApp, its relayer/keeper services and API → `skill_load('web-methodology')`
(`skill_load('web-client-side')` for wallet-connect/transaction-prompt phishing surfaces). Deployment scripts, CI secrets and
package supply chain → `skill_load('cicd-methodology')`. A bug-bounty program's own rules → `skill_ref('bugbounty-methodology', 'program-scope')`.

## The hard line: local chain only

Dynamic work runs on a chain you start in the pod (anvil, `forge test`, `solana-test-validator`), against code you built
from source. Never send a transaction, deploy, approve, sign or simulate-with-state-change against a public network or
public testnet, never use or request a private key or seed that holds value, and never move funds. The permitted
contact with a live chain is *reading*: state and bytecode via
`eth_call`, `eth_getCode`, `eth_getStorageAt`, `solana program show`, through an RPC endpoint the operator declared as a tooling
host in `engagement.yaml` — an undeclared endpoint is a scope refusal (`rules/core.md` §1). A source audit's first
dynamic step against the local instance you started is an `active-interaction` gate (`host=127.0.0.1:<port>`).

## Method

1. **Intake and model** (`skill_ref('code-audit-methodology', 'intake-provenance')`): pin the commit and compiler
   version, list contracts/programs, external dependencies and the deployed-vs-source relationship (verified source? an
   audited tag? an upgradeable proxy?). Record the chain model — EVM account/storage, Solana accounts-and-programs, or other
   (`references/solana-and-other-chains.md` has the table).
2. **Static pass first** (`references/local-validation.md`): `slither` summary, entry-point and auth printers,
   upgradeability checks. Static output is a lead generator: each result is triaged by hand.
3. **Authority and upgrade review** (`references/evm-access-upgrade.md`): every state-changing entry point against who
   may call it, every initializer, the proxy pattern, storage layout, delegatecall targets, admin/timelock/multisig design.
4. **Logic, reentrancy, oracles** (`references/logic-reentrancy-oracle.md`): external-call ordering, share/price
   accounting, oracle freshness and manipulability, rounding, unchecked returns, flash-loan-shaped sequences.
5. **Signatures and privileged transactions** (`references/signatures-transactions.md`): what is signed, by whom,
   with what domain/nonce/deadline; replay across chains and contracts; multisig, timelock and delegated-execution design.
6. **Solana/other models** (`references/solana-and-other-chains.md`) when the target is not EVM; circuits and proof
   verifiers go to `references/zk-circuits.md`, and controls that live off-chain (bridge verifiers, signers) to
   `references/signer-and-verifier-trust.md`.
7. **Prove locally** (`references/local-validation.md`): a failing Foundry/Halmos property or a local-validator
   transaction, with the negative control that shows the guarded path holds, then the severity statement.

## Using the references

| Area | Reference |
|---|---|
| An `initialize`, `onlyOwner`, `delegatecall` or proxy (Transparent, UUPS, Beacon, Diamond) in the tree: access control, storage layout, `selfdestruct` after EIP-6780; funds that leave an account on arrival, a type-4 transaction (EIP-7702 delegate); a caller admitted by a score or trust level against a stored threshold (ERC-3643 issuers) | `references/evm-access-upgrade.md` |
| An external call before a state write (reentrancy: single, cross-function, cross-contract, read-only, token-hook), a price feed or TWAP, ERC-4626 shares, pool math rounding, Uniswap v4-style hooks, unchecked calls, flash-loan sequences, OWASP SC Top 10 mapping | `references/logic-reentrancy-oracle.md` |
| `ecrecover`, `permit`, EIP-712/EIP-1271 or EIP-7702 authorizations in the code: domains, nonces/deadlines, Safe/multisig operations, timelocks, approvals and blind-signing risk | `references/signatures-transactions.md` |
| A Solana program: account validation (owner, signer, PDA/bump, CPI target, type cosplay, closing, duplicates), Token-2022, upgrade authority; Move/CosmWasm/other-chain model table; `<<` or `checked_shl` on `u128`/`u256` | `references/solana-and-other-chains.md` |
| Open for a cross-chain app or bridge, a Safe or multisig confirmed through a web interface or proposing a `DelegateCall`, Solana durable-nonce accounts a multisig member holds, or code that generates keys | `references/signer-and-verifier-trust.md` |
| Open when the tree holds Circom or other circuits, a proof transcript, or a verifier contract: under-constrained signals, Fiat-Shamir binding, verifier input checks | `references/zk-circuits.md` |
| A static pass to run or a hypothesis to prove: Foundry (`forge`, `cast`, `anvil`), Slither, Halmos, solana-test-validator; local fork rules; the PoC and negative-control standard | `references/local-validation.md` |

## Gate discipline

| Action | Gate kind (`rules/core.md` §2) | One-line why |
|---|---|---|
| Reading source, building, running Slither, `forge test` on the pinned tree | none for a source audit's static work | offline; the tree is the evidence |
| First dynamic step on a local anvil/validator you started | `active-interaction` (`host=127.0.0.1:<port>`), logged and runs | local instance, source-audit rule |
| Read-only RPC reads of a live chain (`cast call`, `cast storage`, `solana program show`, `--fork-url` at a pinned block) | none if the endpoint is a declared tooling host; otherwise `scope` | third-party service; undeclared hosts are refused |
| Any transaction, deployment, approval, signature or `cast send`/`forge script --broadcast` against a non-local chain | `out-of-scope` — always denied | funds and third parties are on that chain |
| Using a private key or mnemonic that is not a published local test account | `out-of-scope` against any public chain; recorded as an evidence file only | a found key is reported, never used or balance-checked |
| Contacting the vendor/protocol team about a finding | `disclosure` | source-audit rule for third-party contact |
| Cracking a recovered keystore/mnemonic | `crack` | the operator's alone |

Scoping rules:

- **Funds stay put.** A finding that "drains" a contract is demonstrated as a failing invariant on a local copy
  (attacker balance in a Foundry test), never by touching the deployed one, even a deployment that looks abandoned.
- **Addresses in the source are not scope.** A hard-coded token, oracle, router or admin address is a dependency to
  model, not a target; interacting with it on a live chain is outside the engagement.
- **Local test keys only.** Foundry/Anvil's well-known development accounts (chain id 31337) are for local chains. A
  private key found in a repo or `.env` is a `secrets-history` finding (`skill_ref('code-audit-methodology', 'secrets-history')`)
  recorded without deriving its balance or using it.
- **Severity is conditional on deployed state.** A flaw in source that the deployed bytecode does not contain, or that a
  guarded admin path makes unreachable, is reported as such; compare bytecode with `cast code`/verified source only through
  the read-only path above.

## Evidence and cleanup

Each finding carries: function and line, the broken invariant in one sentence, the Foundry/Halmos test or
validator transcript (`forge test --match-test <name> -vvvv | tee /workspace/evidence/<name>.txt`), the negative control,
tool and compiler versions, and the pinned commit. Local anvil/validator processes are stopped and their state
directories removed at the end of the phase (record with `record_cleanup`). A hand-back is complete when every external
entry point of in-scope contracts has an authority row, every initializer and upgrade path is accounted for, and each
reported finding has a passing negative control beside its failing proof.
