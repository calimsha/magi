# Solana Programs and Other Chain Models

Operator-provisioned tools used here: check `command -v anchor`, `command -v solana-test-validator`, `command -v solana`, `command -v cargo`, `command -v cargo-audit`, `command -v trident`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.
(`toolchain-rust` is in the operator's tool manifest: ask with `tool_request` where the pod lacks a Rust toolchain.)

Scope/ROE: see `web3-methodology` — local validator only; `solana program deploy`, `solana transfer`, `anchor deploy`
or `anchor test` against a non-local cluster are `out-of-scope`. Reading a live cluster (`solana program show`) goes through a
declared RPC endpoint only.

## The Solana model, and why it changes the review

Programs are stateless executables; state lives in *accounts* passed to each instruction. The runtime lets the caller
choose which accounts to pass, so **the program must validate every account it receives**: owner, signer, writability,
identity (PDA derivation), and type. EVM's "who is `msg.sender`" has no counterpart; the question is "which accounts did the
caller supply and which did the program check?". Rust-level hygiene (`unsafe`, panics, arithmetic) is
`skill_ref('code-audit-languages', 'lang-rust')`.

## Prerequisites

- Source tree with `Cargo.toml`/`Anchor.toml`, the IDL if Anchor, and the program ID(s). `anchor --version` and the
  `anchor-lang` version in `Cargo.toml` decide which constraint syntax you are reading.
- **Cluster safety before any `anchor` command:** read `Anchor.toml` `[provider] cluster`. `anchor test` *deploys new
  versions of all workspace programs to the configured cluster*; only on a localnet does it start a local network itself.
  Anything other than `localnet` → stop and surface it. The local backend may default
  to Surfpool, which can mirror mainnet state from a remote RPC. For an offline
  run use `--validator legacy` (`solana-test-validator`) and confirm the validator has no `--url`/clone flags; record the
  `anchor --version` and backend in the evidence.

## Step 1 — Instruction × account table

One table per instruction, from the source (Anchor `#[derive(Accounts)]` structs or native `next_account_info` sequences):

| Account | Expected owner | Signer? | Writable? | Identity check | How validated in code |
|---|---|---|---|---|---|

## Step 2 — The account-validation classes

Review each instruction against all of these classes:

| Class | Question | Anchor control |
|---|---|---|
| Signer authorization | is the authority account required to sign? | `Signer<'info>`; manual `is_signer` |
| Account data matching | does the account the caller passed match the authority stored in state? | `has_one = authority` |
| Owner checks | is the account owned by the expected program? | `Account<'info, T>` (owner + discriminator); on `UncheckedAccount`/`AccountInfo` add `owner = …` |
| Type cosplay | can an account of type A be passed as type B? | Anchor's 8-byte discriminator; native programs need an explicit tag |
| Initialization | can an initialised account be re-initialised? | `init` (not `init_if_needed` without a state check) |
| Arbitrary CPI | is the CPI target program id pinned? | `Program<'info, Token>` (id + executable) rather than a caller-supplied `AccountInfo` |
| Duplicate mutable accounts | can the same account be passed twice as two mutable roles? | `constraint = a.key() != b.key()` |
| Bump canonicalization | does the program accept a caller-supplied bump? | `seeds = [...], bump` (canonical bump via `find_program_address`) |
| PDA sharing | are seeds domain-separated (per pool/user), or does one PDA authorize unrelated state? | seeds include the distinguishing account keys |
| Closing accounts | after `close`, can the account be revived in the same transaction, or lamports drained to an attacker-chosen target? | `close = destination` with a constrained destination; data zeroed and discriminator closed |
| Sysvar spoofing | is a passed sysvar account the real one? | `Sysvar<'info, Clock>`/`Sysvar::get()`; verify the instructions sysvar id before introspection |

Further checks: `remaining_accounts` and any loop over them (unvalidated by definition);
arithmetic (release builds wrap unless `overflow-checks = true` under `[profile.release]` in `Cargo.toml`: check it and
`checked_*` use); rent-exemption and lamport-balance assumptions; unbounded account
reallocation; Token-2022 (`token_interface`) extensions that change transfer semantics (transfer fee, transfer hook,
permanent delegate, non-transferable) when the program assumes SPL-Token behaviour; and the upgrade authority:

```bash
solana program show <PROGRAM_ID> --url "$DECLARED_RPC"      # read-only: program data address, authority, last deploy slot
```
An upgrade authority held by one key (or absent: immutable) is the Solana analogue of the EVM owner/proxy-admin question in
`skill_ref('web3-methodology', 'evm-access-upgrade')`; record it with the slot of the read.

## Step 3 — Local validation

```bash
cargo clippy --all-targets -- -D warnings                  # leads, not verdicts
cargo audit                                                # RustSec advisories for Cargo.lock (needs the advisory DB the operator supplies)
anchor build                                               # compiles the program to target/deploy/<name>.so
solana-test-validator --reset --bpf-program <PROGRAM_ID> target/deploy/<name>.so   # local-only validator
anchor test --skip-local-validator                         # runs the TS/Rust tests against the validator you started
```
(`--clone-upgradeable-program` copies a live program and *requires* `--url`, so it is a live-RPC read — declared
endpoint only.) Without `--skip-local-validator`, `anchor test` starts its own network on a localnet config.

For property-style testing, Trident (Ackee) is a Solana program fuzzer: `cargo install trident-cli`, then
`trident fuzz run <fuzz_test>`; installation is
operator-provisioned. Prefer the project's own tests plus one targeted negative test per class below.

**Proof shape (client test; adapt to the Anchor client syntax of the version in `Cargo.toml`):**

```ts
it("rejects an authority that did not sign", async () => {
  let failed = false;
  try { await program.methods.withdraw(new BN(1)).accounts({ vault, authority: attacker.publicKey })   // attacker passed, not signing
                          .signers([]).rpc(); }
  catch (e) { failed = true; }
  assert.isTrue(failed, "instruction executed without the authority's signature");
});
it("accepts the real authority", async () => { await program.methods.withdraw(new BN(1)).accounts({ vault, authority: owner.publicKey })
                          .signers([owner]).rpc(); });                      // positive control
```
Repeat per class: wrong-owner account, wrong-type account, duplicate mutable accounts, non-canonical PDA, spoofed sysvar,
substituted CPI program. A vulnerable instruction *succeeds* on the negative case; the fixed build rejects it and the
positive control still passes. Capture `anchor test` output and the validator log under `.anchor/program-logs/`.

## Other chain models

No installed tool workflow covers these: apply the questions, mark coverage "model-level", and check which tools
the operator has provisioned before claiming dynamic coverage. A Move arithmetic lead is not left at model level: it
has a local unit test (below).

| Model | State/authority model | Review questions |
|---|---|---|
| EVM (Ethereum and EVM-equivalent L1/L2) | contract storage; `msg.sender`/signature authority | the EVM references of this skill; add the L2's own differences (sequencer, precompiles, opcode support) before porting an assumption |
| Move (Aptos, Sui) | resources/objects with abilities (`copy`, `drop`, `store`, `key`); capabilities as authority | who can obtain each capability/`&signer`; abilities that let a resource be copied, dropped or stored where it should not be; `public`/`entry`/friend visibility; generic type-argument confusion; module upgrade policy; Sui owned vs shared objects (shared = anyone can submit transactions touching it) |
| CosmWasm (Cosmos SDK chains) | contract entry points `instantiate`/`execute`/`query`/`migrate`/`reply`; `info.sender` | `execute` handlers without a sender check; `migrate` guarded by the admin; submessage `reply` handling and error paths; IBC packet/ack callbacks trusting the counterparty; funds attached vs funds credited; `cosmwasm-check` validates a Wasm artifact (`https://github.com/CosmWasm/cosmwasm`, `packages/check`) |
| Bitcoin-style script, Substrate/ink!, others | out of scope here | name the gap in the hand-back |

### Move: the shift that does not abort

**Assumption:** Move aborts on overflow, so arithmetic is safe. `+`, `-`, `*` and narrowing casts abort; `<<`
aborts only when the shift count reaches the type's width and otherwise drops the high bits silently, so fixed-point
code guards it by hand, and the guard can be wrong.
**Signal:** a concentrated-liquidity or lending protocol with its own big-integer math; `checked_shl`-style helpers;
`<<` on `u128`/`u256`.
**Where:** tick and price math, amount-from-liquidity (`get_delta_a` and the like), and each helper's bound constant: a
`<< 64` on a `u256` is safe only for values below `1 << 192`. Forks carry the same math module.
**Test (local, no chain):** a `sui move test` or `aptos move test` unit test calling the math function with the values
at and above the bound and with adjacent ticks and very large liquidity; assert it aborts, or that the required amount
grows with the liquidity. The toolchain is outside the tool manifest: ask with `gate_request(kind="operator")`, with
the framework dependencies vendored (the build fetches them otherwise).
**Proof:** a token amount that collapses (1 unit owed for enormous liquidity).
**Not it:** a bound that is correct for that shift width; a shift of a value an earlier check already caps.

## Negative controls and false positives

- A raw `AccountInfo` field that is only read to display a label, never to authorize or move value, is not a finding.
- An authority check performed by a CPI into another program (token program `transfer` requiring the owner's signature) is
  a control: trace it before reporting a "missing signer".
- `init_if_needed` on an account whose state check blocks re-initialization is acceptable; show the check.
- An immutable program (no upgrade authority) removes the upgrade-trust finding but not the logic ones.

## Evidence and completion

Evidence: the instruction×account tables, per-class test pairs, `anchor --version`/validator flags, `solana program show`
output with slot, Cargo profile settings. Complete when every instruction has a table with all eleven classes answered
(vulnerable / controlled with the control named / not applicable with the reason).
