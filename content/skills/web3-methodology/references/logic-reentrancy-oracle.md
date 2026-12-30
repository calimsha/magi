# EVM Logic, Reentrancy and Oracle Review

Operator-provisioned tools used here: check `command -v forge`, `command -v slither`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `web3-methodology` — every proof below runs in a local Foundry test or local anvil; mock tokens, mock
oracles and a mock flash lender are fixtures you write in the test tree, never calls to live protocols.

## Prerequisites

- The authority table from `skill_ref('web3-methodology', 'evm-access-upgrade')` (who can call what).
- The state-transition table and invariants: `skill_ref('code-audit-methodology', 'business-logic-invariants')`. Write the
  invariants *before* hunting bugs; a bug here is a broken invariant, so a list of them is the work product:
  solvency (`token.balanceOf(vault) >= sum(userClaims)`), conservation (`totalSupply == sum(balances)`), share price never
  decreasing except by realised loss, debt never created without collateral, and monotone counters/nonces.

## Reentrancy

Classes to test, with the shape each needs:

| Class | Shape |
|---|---|
| Single-function | external call (`call{value}`, token transfer with a hook) *before* the state update of the same function |
| Cross-function | function A calls out; the callback enters function B that reads the not-yet-updated state of A |
| Cross-contract | callback enters a *different* contract of the system that trusts this one's current state |
| Read-only | callback enters a `view` function (share price, `getRate`) that another protocol reads mid-execution; no state write needed in the victim's own contract |
| Token-hook | ERC-777 `tokensToSend`/`tokensReceived`, ERC-721 `onERC721Received` (via `safeTransferFrom`/`_safeMint`), ERC-1155 receiver callbacks |

Static leads: Slither's `reentrancy-eth`, `reentrancy-no-eth`, `reentrancy-benign`, `reentrancy-events`,
`reentrancy-balance` detectors (`slither . --detect reentrancy-eth,reentrancy-no-eth`). Treat them as a list of external calls to
inspect: for each, record the state read before and written after, and which functions share that state.

Guard review: `nonReentrant` must cover *every* function sharing the state, including the views another protocol reads
(`nonReentrant` writes state, so it cannot decorate a view; OpenZeppelin's `nonReentrantView`, or a check of
`_reentrancyGuardEntered()` in releases without it, makes one revert mid-call). A transient-storage guard
(`ReentrancyGuardTransient`, OpenZeppelin) needs a chain that supports EIP-1153: confirm the target chains do.
Checks-effects-interactions ordering is the other control; confirm by reading, then by test.

**Proof (Foundry), invariant-shaped:**

```solidity
contract Reenter {
    Vault v; uint256 depth;
    constructor(Vault _v) { v = _v; }
    function attack() external payable { v.deposit{value: msg.value}(); v.withdraw(msg.value); }
    receive() external payable { if (depth++ < 3 && address(v).balance >= msg.value) v.withdraw(msg.value); }
}
function test_cannotWithdrawMoreThanDeposited() public {
    vm.deal(victim, 10 ether); vm.prank(victim); vault.deposit{value: 10 ether}();      // honest funds
    Reenter a = new Reenter(vault); vm.deal(address(a), 1 ether);
    a.attack{value: 1 ether}();
    assertLe(address(a).balance, 1 ether, "attacker extracted victim funds");           // fails on a vulnerable vault
}
```
Negative control: the identical test against the patched vault (or `nonReentrant` added in a local copy) passes. Run
`forge test --match-test test_cannotWithdrawMoreThanDeposited -vvvv | tee /workspace/evidence/reentrancy.txt` for the failing
and passing variants and keep both outputs.

## Oracles and price inputs

| Input | Review |
|---|---|
| Spot price from AMM reserves/balances (`getReserves`, `balanceOf(pair)`) | manipulable inside one transaction with a flash loan: lead whenever it prices collateral, mints, or liquidates |
| TWAP | window length vs cost of moving the price; low-liquidity pools; whether the observation cardinality is actually initialized |
| Chainlink data feed | `latestRoundData()` returns five values; Chainlink's sample consumer reads only `answer`, so a copy of it has no staleness check. Verify: `answer > 0`, `updatedAt` within the feed's heartbeat, `decimals()` used (not assumed 8/18), the feed is the right pair/denomination |
| L2 deployments | a sequencer uptime feed check: answer `0` = up, `1` = down, then a grace period measured from `startedAt` |
| Custom keeper/off-chain price | who can write it, whether it is signed (→ `skill_ref('web3-methodology', 'signatures-transactions')`), bounds on movement |

**Proof:** a local mock aggregator implementing the consumer's interface; one test returns a stale `updatedAt` (older than
the heartbeat) and a non-positive `answer`, asserting the consumer reverts; the control returns a fresh price and the
consumer accepts it. For spot-price manipulation, a test that swaps a large amount into a *local* mock pair in the same
transaction before calling the consumer and asserts the consumer's price moved by more than a stated tolerance.

## Share-price accounting (ERC-4626-style vaults)

The first-depositor *inflation attack*: an attacker deposits a minimal amount, donates assets directly to the vault to
inflate price per share, and a later depositor's shares round to zero or low. The mitigation is a virtual-shares/decimals
offset (OpenZeppelin ERC-4626).
Checks: rounding direction of `convertToShares`/`previewDeposit` (down for what the vault mints, up for what the user owes);
whether `totalAssets()` is read from `balanceOf` (donation-manipulable) or internal accounting; minimum-shares or
dead-shares guard at initialization; first-deposit behaviour on an empty vault. Proof: attacker deposits 1 wei, donates
`X`, victim deposits `X - 1`; assert victim's redeemable value is at least a stated fraction of what they put in.

## Arithmetic, casting, token assumptions

- Solidity ≥0.8 reverts on overflow, except inside `unchecked {}` and inline assembly; explicit down-casts
  (`uint128(x)`) truncate silently (use `SafeCast`). Slither's `divide-before-multiply` and `incorrect-exp` are the
  quick leads.
- Rounding: every division is a choice of who gets the remainder; find sequences where a small-amount loop extracts the
  dust (Foundry fuzz test with `bound()` on the amount, asserting `after >= before`), and see § Rounding that reaches
  the invariant where the rounded value prices something.
- Return values: low-level `call` results ignored (`unchecked-lowlevel`), ERC-20s that return nothing (use `SafeERC20`),
  `unchecked-transfer`.
- Token variance the accounting must survive: fee-on-transfer and rebasing (use balance deltas), ERC-777 hooks, pausable/
  blocklisting tokens (a payout loop that reverts on one blocked recipient — DoS), `decimals() != 18`, approval-race tokens.
- Denial of service: unbounded loops over user-growable arrays, push payments to many recipients (`calls-loop`), a
  receiver that reverts to freeze withdrawals.
- Randomness from `block.timestamp`, `blockhash` or `prevrandao` is proposer/searcher-influenced (`weak-prng`).

## Rounding that reaches the invariant

**Assumption:** a rounding error is worth a wei, and solvency holds in aggregate. When the rounded number
feeds the pool invariant and balances can be pushed to a few wei, one unit is a large fraction, the invariant drops,
and pool shares become cheap.
**Signal:** stable or composable pool math, scaling factors from rate providers (wrapped staking tokens), mixed
decimals, a pool that holds its own share token, batched swaps that settle only at the end.
**Where:** scaling up and down around the swap: an amount-out scaled with `mulDown` on the exact-out path where it
should round up.
**Test (local):** an invariant handler that drains balances to wei scale, then swaps back and forth with tiny amounts
in both directions; assert the pool share's value never falls and a round trip never pays the caller.
**Proof:** a repeatable loss per operation that a loop in one transaction turns into more than its cost.
**Not it:** dust bounded below gas cost; a minimum-balance rule that keeps the pool out of the lossy range (test it).

## Uniswap v4-style hooks

**Assumption:** the pool's math sets the price and a hook only adds a fee. A hook is arbitrary code in the
swap path, fixed in the pool key at initialization, and with return-delta permissions it changes what is paid.
**Signal:** a non-zero `hooks` in the pool key; an address whose low bits grant `beforeSwapReturnDelta` (`1 << 3`) or
`afterSwapReturnDelta` (`1 << 2`); a hook holding liquidity, rebalancing, or upgradeable.
**Where:** each callback and the accounting behind it: who may call it, which pools it accepts, what state a quote
reads that a swap or mint in the same transaction can move.
**Test (local, `forge test` on vendored v4 code, hook deployed with `deployCodeTo` at an address with its bits):** call
the callbacks as a stranger (the hook itself must refuse anyone but the `PoolManager`; the core does not do it for it);
initialize a second pool naming the hook with your own token (the core lets anyone: the hook must refuse, or keep its
state per `PoolId`); assert quoted equals swapped output and the hook's balances cover its books across add, swap and
remove with tiny and large amounts.
**Proof:** a delta that diverges from the token accounting, or one pool moving another's funds.
**Not it:** a no-hook pool; a fee-only hook with a bounded delta.

## Flash-loan-shaped sequences

Any rule that reads same-block balance, price or voting weight can be composed with a loan inside one transaction:
governance weight taken at proposal-time rather than a prior snapshot, liquidation that uses spot price, rewards computed
from current balance. Test locally with a mock lender (borrow → manipulate → call target → repay) in one Foundry test; the
finding states the capital the sequence needs and what it extracts. No live lender is involved.

## Classification

OWASP Smart Contract Top 10, **2026 edition**: SC01 Access Control Vulnerabilities, SC02
Business Logic Vulnerabilities, SC03 Price Oracle Manipulation, SC04 Flash Loan–Facilitated Attacks, SC05 Lack of Input
Validation, SC06 Unchecked External Calls, SC07 Arithmetic Errors (Rounding & Precision), SC08 Reentrancy Attacks, SC09 Integer
Overflow and Underflow, SC10 Proxy & Upgradeability Vulnerabilities. Ids differ from the 2025 edition: cite the edition
year with every id. Severity follows the program's/ROE's scale and the *proven*
local impact, with likelihood stated (who can trigger it, with what capital).

## Negative controls and false positives

- Slither `reentrancy-benign`/`reentrancy-events`/`reentrancy-unlimited-gas` rarely carry impact; promote only with a failing
  invariant.
- A callback that re-enters a function guarded by the same lock reverts: that is the control working, record it.
- A staleness check that is present but uses a heartbeat longer than the feed's is a weak control: compare to the feed's
  published heartbeat before rating.
- An oracle "manipulation" on a pool with deep liquidity and a TWAP window longer than the attacker can afford is a
  cost-benefit statement, not a Critical.

## Evidence and completion

Evidence: invariant list, each failing test with its passing-control twin, mock-oracle and flash-lender fixtures in the test
tree, Slither detector output restricted to triaged items. Complete when every external call has been classified
(reentrancy relevant / not, with reason), every price or rate input has a row in the oracle table, and each vault-like
contract has its first-deposit and donation case tested.
