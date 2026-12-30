# Local Validation — Slither, Foundry, Halmos, and the PoC Standard

Operator-provisioned tools used here: check `command -v forge`, `command -v cast`, `command -v anvil`, `command -v slither`, `command -v slither-check-upgradeability`, `command -v slither-check-erc`, `command -v halmos`, `command -v solc`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `web3-methodology`. Everything here runs on the pinned tree in the pod and on a chain started on `127.0.0.1`.
The first dynamic step against that local node is an `active-interaction` gate (`host=127.0.0.1:<port>`).

## Environment

```bash
forge --version; cast --version; anvil --version; slither --version; solc --version
forge build 2>&1 | tail -20
```
Record every version in the evidence file: detector sets, compiler behaviour and cheatcodes change between releases.

- **No downloads from the pod.** Foundry installs a missing `solc` unless told otherwise; set `solc = "<path-to-provisioned-solc>"`
  or `offline = true` in `foundry.toml`. A build that fails for a missing compiler or dependency
  (`forge install`/`soldeer` fetch over the network) is a hand-back item naming the exact prerequisite; use vendored `lib/` only.
- Slither needs a solc matching the pragmas (`solc-select`, operator-provisioned) and builds the project through
  `crytic-compile` (Foundry/Hardhat detected automatically).
- A node is started only on loopback, on a free port you name in the `active-interaction` gate:
  `anvil --host 127.0.0.1 --port <free-port> --chain-id 31337` (anvil's defaults are host `127.0.0.1`, port `8545`; use
  the default only when nothing else of the engagement holds it).
  Anvil's published well-known development accounts are for this chain id only. Tests that need no node (`forge test`) start
  none.

## 1. Static pass (Slither)

```bash
slither . --print human-summary,contract-summary                       # orientation: sizes, features, risk flags
slither . --print entry-points,vars-and-auth                           # authority inputs (see evm-access-upgrade)
slither . --exclude-dependencies --filter-paths "lib|test|script|mock" \
        --json /workspace/evidence/slither.json 2>&1 | tee /workspace/evidence/slither.txt
slither . --checklist > /workspace/evidence/slither-checklist.md       # grouped by impact/confidence
slither-check-upgradeability . <Impl> --proxy-name <Proxy>             # upgrade review
slither-check-erc <file.sol> <Token> --erc erc20                       # standards conformance
```
(Run `slither --help` first and capture it: the option set tracks the release.)

Triage rule: every High/Medium result gets one of *confirmed (test written)*, *false positive (reason)*, *needs
context (what is missing)*. A detector's confidence is not a verdict. Results in `lib/`, tests and mocks are excluded
explicitly and the exclusion recorded. A clean Slither run is a statement about what Slither's detectors model,
not about the code.

## 2. Unit, fuzz and invariant tests (Foundry)

```bash
forge test -vvv 2>&1 | tee /workspace/evidence/forge-all.txt
forge test --match-test test_cannotWithdrawMoreThanDeposited -vvvv 2>&1 | tee /workspace/evidence/<finding>.txt
forge coverage                                                         # which lines the suite (incl. your tests) reached
```

`foundry.toml` settings that make a result reproducible:

```toml
[fuzz]
runs = 1000
seed = "0x1"            # deterministic reproduction; record the value used
[invariant]
runs = 256
depth = 500             # calls per sequence
fail_on_revert = false  # reverts inside handlers are not failures
```

**Invariant test with a handler**: functions
named `invariant_*` are checked after every call of random sequences; point `targetContract` at a *handler* that
constrains inputs and tracks ghost variables, not at the raw contract:

```solidity
contract VaultInvariants is Test {
    Vault vault; VaultHandler handler;
    function setUp() public { vault = new Vault(token); handler = new VaultHandler(vault, token); targetContract(address(handler)); }
    function invariant_solvency() public view {
        assertGe(token.balanceOf(address(vault)), handler.ghost_depositSum() - handler.ghost_withdrawSum());
    }
}
```
Calibrate the handler with a **seeded bug**: introduce a known break in a local copy (skip a balance update) and confirm
the invariant fails; an invariant suite that cannot fail proves nothing. Then run on the real code.

**Fork tests (read-only live state):** `forge test --fork-url "$DECLARED_RPC" --fork-block-number <N>` reads live state
through the declared endpoint at a pinned block (pinning keeps the result reproducible). The fork is a *local copy*: writes happen only in
the test's in-memory EVM. Rules: a declared host only (else `scope` gate); pin the block; no `vm.broadcast`/
`forge script --broadcast`; any test that reaches a third-party contract with side effects (an off-chain oracle callback)
is reported to the operator, not run again. Prefer deploying the pinned source on a clean local chain, which needs no
endpoint at all.

## 3. Property fuzzing (a longer invariant run)

```bash
FOUNDRY_INVARIANT_RUNS=2000 FOUNDRY_INVARIANT_DEPTH=500 forge test --match-contract VaultInvariants 2>&1 | tee /workspace/evidence/invariants.txt
```
A failing invariant prints a
call sequence: replay it as a unit test (that test is the finding's proof). Passing means "no counterexample in
this budget": record `runs`, `depth`, seed and the contract set. Seed a known break first, as above.

## 4. Symbolic checks (Halmos)

Halmos is a symbolic-testing tool over Foundry tests: functions named `check_<name>(…)` with symbolic parameters, run by
`halmos` from the project root. Use it for small pure properties (arithmetic
conservation, a transfer's balance deltas); it explores paths within its loop/array bounds, so "no counterexample" is
bounded and the bounds go in the evidence.

## 5. The PoC and negative-control standard

Follow `skill_ref('code-audit-methodology', 'dynamic-verification')`; the on-chain version of its rules:

1. **One failing test per finding**, deterministic (seed, pinned block if forked, compiler pinned), runnable with one
   command that is in the finding.
2. **Attacker has only attacker powers** in the test: a fresh address with the balance the scenario states (flash-loan
   capital is a stated assumption backed by the mock lender), no `vm.prank(owner)`, no `vm.store`/`vm.etch` on the system
   under test beyond fixture setup.
3. **Negative control:** the same scenario against the fixed contract (local patch), or the guarded entry point, passes.
   A failing test whose control also fails is a broken harness.
4. **Positive control:** the honest path of the same function works in the same harness.
5. **Impact in numbers from the test**: attacker balance delta, victim loss, locked funds. Not "could drain".
6. **Run twice, from clean** (`forge clean && forge test --match-test …`) and keep both outputs.

## Cleanup

```bash
pkill -f 'anvil --host 127.0.0.1' ; pkill -f solana-test-validator    # only the processes you started (check `pgrep -af` first)
```
Remove only what the harness registered or you created under `/workspace` (`out/`, `cache/`, `corpus/`, `test-ledger/`),
dry-run `ls` first, then `record_cleanup`. Evidence files stay.

## Completion

The validation phase is complete when: Slither's High/Medium results are each triaged; every finding has its failing test,
negative and positive controls and run-twice outputs; each invariant suite has a seeded-bug calibration result; tool and
compiler versions plus fuzz/invariant budgets are in the evidence; and any gap (tool absent, dependency not vendored,
no RPC declared) is named in the hand-back as coverage not achieved.
