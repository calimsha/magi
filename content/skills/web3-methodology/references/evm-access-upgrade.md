# EVM Access Control, Initializers and Upgrade Safety

Operator-provisioned tools used here: check `command -v forge`, `command -v slither`, `command -v slither-check-upgradeability`, `command -v cast`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `web3-methodology` — local chain only; live-chain contact is read-only through a declared RPC endpoint.
Version caveat: EVM behaviour depends on the hardfork the target chain runs; record `solc` version, `evm_version`
(`foundry.toml`) and the chains the code deploys to before rating anything that depends on opcode semantics.

## Prerequisites

- A pinned source tree that builds: `forge build` (Foundry) or the project's own build recorded in intake.
- Deployment scripts/config (`script/`, `deploy/`, `hardhat.config`, `*.json` address books) — owner, admin, proxy and
  timelock wiring is usually decided there, not in the contract.
- If the declared RPC endpoint exists, deployed state is read with `cast call`/`cast storage`; otherwise the deployment
  config in the repo is the only evidence and the finding says so.

## Step 1 — Authority table (every state-changing entry point)

```bash
slither . --print entry-points            # state-changing entry points and the variables they write
slither . --print vars-and-auth           # variables written and the authorization (modifiers) of each function
slither . --print function-summary
```

Build the table by hand from the printers plus
the source — one row per external/public non-view function:

| Entry point | Writes | Check on caller | Who can satisfy it | Single key? | Delay? |
|---|---|---|---|---|---|

Questions per row:

- No check on something that moves funds, sets an oracle/fee/recipient/implementation, pauses, or mints → lead.
- `tx.origin` used for authorization (a phishing contract the owner calls passes the check) → lead.
- Role design: who holds `DEFAULT_ADMIN_ROLE` in OpenZeppelin `AccessControl`; whether role admins can grant themselves
  unrelated roles; `renounceOwnership`/`renounceRole` reachable by mistake; ownership transfer one-step (typo bricks
  or hands it over) vs two-step (`Ownable2Step`).
- Who the owner *is* in deployment: read `cast call <proxy> "owner()(address)" --rpc-url "$DECLARED_RPC"`, then
  `cast code <owner>` (empty = EOA, a single key; contract = multisig/timelock to inspect). An EOA owner of an upgradeable
  proxy holding user funds is a finding class of its own (single-key upgrade authority).
- Emergency powers: a pause/guardian role that can also upgrade, drain or change oracles.

**Prove with paired controls** (Foundry; both must pass for the row to count as verified):

```solidity
contract AuthorityTest is Test {
    Vault vault; address owner = makeAddr("owner"); address attacker = makeAddr("attacker");
    function setUp() public { vm.prank(owner); vault = new Vault(); }
    function test_setFee_attackerReverts() public { vm.prank(attacker); vm.expectRevert(); vault.setFee(1); }   // negative
    function test_setFee_ownerSucceeds()   public { vm.prank(owner); vault.setFee(1); assertEq(vault.fee(), 1); } // positive
}
```
`forge test --match-contract AuthorityTest -vvv | tee /workspace/evidence/authority.txt`. A missing check shows up as the
negative test failing; the positive test proves the harness is not reverting for an unrelated reason.

## Step 2 — Initializers and proxy patterns

| Pattern | Where upgrade authority lives | Typical flaw |
|---|---|---|
| Transparent proxy (ERC-1967 admin slot) | proxy admin (often a `ProxyAdmin` contract) | EOA/unknown admin; admin can also call logic functions; selector clash |
| UUPS (ERC-1822 history, ERC-1967 slots) | **in the implementation** (`upgradeToAndCall`, `_authorizeUpgrade`) | unprotected `_authorizeUpgrade`; implementation never initialized; upgrade to a non-UUPS implementation bricks the proxy |
| Beacon | the beacon's owner upgrades every proxy at once | beacon owner = single key; blast radius = all proxies |
| Diamond (ERC-2535) | `diamondCut` and facet registry | selector collisions across facets; shared storage without namespacing |
| Minimal clones (ERC-1167) | none; immutable pointer to the implementation | implementation uninitialized or self-destructible assumptions |

ERC-1967, ERC-2535 and ERC-7201 are Final; ERC-1822 is Stagnant. OpenZeppelin's `UUPSUpgradeable` requires
`_authorizeUpgrade` *to be overridden with access restriction*: check that the override has one.

Checks:

1. **Initializer reachable by anyone.** `initialize`/`init` without the `initializer` modifier, or with a modifier but
   no caller restriction on a contract deployed through a separate transaction (front-runnable between deploy and
   init). Test the *implementation* directly as well as the proxy: the implementation should call
   `_disableInitializers()` in its constructor.
2. **Re-initialization.** `reinitializer(n)` versions: a new version's initializer that an attacker can call on the
   existing proxy; initializer ordering across inherited upgradeable contracts (`__Ownable_init` not called).
3. **Storage layout between versions.** Append-only. Compare with Foundry:

   ```bash
   forge inspect src/V1.sol:Vault storageLayout > /tmp/v1.txt
   forge inspect src/V2.sol:Vault storageLayout > /tmp/v2.txt
   diff /tmp/v1.txt /tmp/v2.txt
   ```
   (`forge inspect <path:Contract> storageLayout`.)
   Any inserted, reordered or retyped slot is a lead; proxy-side variables colliding with implementation slots too. Prefer
   ERC-7201 namespaced storage in new code; check the `@custom:storage-location erc7201:<id>` hash matches the formula
   `keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))` from the ERC.
4. **Slither's upgradeability checks.**
   ```bash
   slither-check-upgradeability . Vault --proxy-name VaultProxy
   slither-check-upgradeability . VaultV1 --new-contract-name VaultV2
   ```
   (checks include
   `function-id-collision`, `missing-init-modifier`, `order-vars-contracts`, `order-vars-proxy`, `variables-initialized`.)
5. **Local proof of takeover.**
   ```solidity
   function test_implementationCannotBeInitialized() public {
       vm.prank(attacker); vm.expectRevert();       // fails (no revert) if the constructor did not disable initializers
       impl.initialize(attacker);
   }
   function test_proxyInitializedOnce() public {
       vm.prank(attacker); vm.expectRevert(); Vault(address(proxy)).initialize(attacker);
   }
   ```
6. **Read deployed slots when RPC is declared:** `cast storage <proxy> 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url "$DECLARED_RPC"`
   is the ERC-1967 implementation slot; `slither-read-storage` reads variables by layout. Both are read-only; record the
   block number with the output.

## Step 3 — `delegatecall`, arbitrary calls, `selfdestruct`

- `delegatecall` to a caller-influenced address runs foreign code with this contract's storage: lead whenever the target
  or calldata is not constant/allowlisted. Multisig modules and diamond facets are the legitimate cases; verify their
  allowlist.
- A contract that makes a call with caller-supplied target and calldata (`target.call(data)`) and holds token
  allowances or ETH is an arbitrary-call confused deputy. Slither's `arbitrary-send-erc20` (`transferFrom` with a
  caller-chosen `from`) and `arbitrary-send-eth` catch the common shapes; confirm exploitability with a test where the
  attacker contract has no privileges.
- **`selfdestruct` after EIP-6780.** On Cancun-and-later chains the opcode only deletes the account when executed in
  the same transaction that created it; otherwise it just sends the balance. So: metamorphic-contract/redeploy
  arguments need the pre-Cancun chain, and
  force-sending ETH via `selfdestruct` still breaks `address(this).balance == internalAccounting` assumptions. State the
  chain's hardfork with any `selfdestruct` finding.
- **EOA-ness checks after EIP-7702.** Accounts can carry delegated code (`0xef0100 || address`) and
  `msg.sender == tx.origin` is no longer confined to the top-level frame; `extcodesize`/`tx.origin`-based "caller is
  a human" or reentrancy guards are unreliable.

## An EOA with a delegate

**Assumption:** an address with a key behaves like a key: it holds what it receives and only its owner moves
it. After an EIP-7702 delegation the delegate's code runs as that account, on its storage and balance, and was installed
without any initializer running.
**Signal:** funds leave an account right after arriving, or in a transaction its owner did not send; a type-4
transaction whose authorization list names it (another account may have sent and paid for that transaction, so the
owner's own history need not show it); a protocol that pays or trusts EOAs.
**Where:** the account code (`0xef0100` followed by the delegate's address), the delegate's `receive`/`fallback`, its
executor and its initializer.
**Test (read-only, declared RPC):**

```bash
cast code <account> --rpc-url "$DECLARED_RPC"      # 0xef0100<delegate>; then read the delegate's verified source or bytecode
cast tx <txhash> --rpc-url "$DECLARED_RPC"         # type 4: the authorization list (delegate, chain id, nonce, signature)
```

and on a fork pinned at a block (`evm_version` `prague` or later), from fresh test addresses: send the account value and
assert it stays; call the executor and initializer as a stranger and assert both revert. An account already
initialized hides an open initializer: delegate a fresh test key to the same contract
(`vm.signAndAttachDelegation(<delegate>, <test key>)`) and call the initializer from a stranger before its owner does.
**Proof:** value forwarded on arrival (a sweeper, usually after a phished authorization), or anyone able to execute or
initialize as the account.
**Not it:** a smart-account delegate that requires `msg.sender == address(this)`, its entry point or the owner's signature
over each call and over initialization.

## A trust score compared with a minimum nobody set

Open only where a contract admits a caller by a stored number (`score >= threshold`, a reputation, trust level or tier):
issuer and identity registries, ERC-3643/ONCHAINID claim issuers among them.

**Assumption:** the gate is closed until somebody is trusted, and a score of zero shuts an issuer out. Storage starts at
zero, so with the threshold unset `0 >= 0` admits everyone the other checks let through, the revoked included.
**Signal:** no initializer, constructor or deployment script sets the threshold; its setter takes zero; the documentation
gives zero as the way to withdraw trust.
**Test (local chain; names from the tree):** deploy with the project's own script or fixture, so that the threshold is the
one it leaves. A deployed registry is read: `cast call <registry> "claimAddThreshold()(uint256)" --rpc-url "$DECLARED_RPC"`.

```solidity
function test_revokedIssuerIsRefused() public {              // fails (no revert) where the gate is open
    vm.prank(manager); registry.setReputation(address(issuer), 0);
    vm.prank(address(issuer)); vm.expectRevert(); holder.addClaim(claimSignedByIssuer);
}
function test_thresholdRefusesOnlyTheRevoked() public {      // control: the same call under a threshold of 1
    vm.startPrank(manager); registry.setClaimAddThreshold(1); registry.setReputation(address(issuer), 0); vm.stopPrank();
    vm.prank(address(issuer)); vm.expectRevert(); holder.addClaim(claimSignedByIssuer);
    vm.prank(manager); registry.setReputation(address(issuer), 1);
    vm.prank(address(issuer)); holder.addClaim(claimSignedByIssuer);
}
```

**Proof:** the first test fails and the control passes, on a holder that granted the issuer no key. Repeat for each action
behind the gate: removing a claim may also revoke it.
**Not it:** a threshold the deployment sets above zero; a gate that refuses while the threshold is zero (nothing passes
until it is set: an upgrade step to report, no bypass); an issuer the holder gave a key; an issuer with no entry, which
reads a default for its type, so set the zero explicitly. Who may become an issuer is a check of its own: where only a
trusted role creates them, the finding is that trust cannot be withdrawn, not that a stranger gets in.
**Siblings:** a limit, quorum or deadline whose unset value means "none"; the same shape outside contracts:
`skill_ref('code-audit-methodology', 'authz-standing-questions')` § Gates that always pass.

## Negative controls and false positives

- Owner-gated setters owned by a timelocked multisig are design, not a vulnerability; centralization is reported only
  as the program/ROE asks (many bounty programs exclude it — `skill_ref('bugbounty-methodology', 'ineligible-classes')`).
- Slither flags on test, mock and `lib/` code are noise: `--exclude-dependencies` and `--filter-paths "lib|test|script"`
  exist for that, and each exclusion is stated in the evidence.
- An unprotected `initialize` on a contract that is *not* proxied and is initialised in its constructor is not a finding.
- A missing check that a deployed-state read shows is never reachable (role revoked, function absent from the
  deployed selector set) is source-only: say "not present in the deployed bytecode at block N".

## Evidence and completion

Evidence: the authority table, printer output, paired-control test results, `storageLayout` diffs, Slither JSON
(`slither . --json /workspace/evidence/slither.json`), deployed-state reads with block numbers. Complete when each
entry point has a verified row, each initializer and upgrade function is accounted for by a passing negative control
or a reported finding, and the owner/admin of every upgradeable contract is identified or named as unknown with the
reason.
