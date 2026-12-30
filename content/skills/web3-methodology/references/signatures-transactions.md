# Signatures and Privileged-Transaction Controls

Operator-provisioned tools used here: check `command -v forge`, `command -v slither`, `command -v cast`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `web3-methodology` — no signing with keys that hold value, no transaction to a public network.
Signatures in proofs come from `makeAddrAndKey(...)` test keys inside a local Foundry test. A private key, keystore or
mnemonic found in the tree is recorded as an evidence file and reported (`skill_ref('code-audit-methodology', 'secrets-history')`);
it is never used, imported into a wallet, or balance-checked.

## Prerequisites

- The signature census: `grep -rnE 'ecrecover|ECDSA\.|SignatureChecker|isValidSignature|permit\(|DOMAIN_SEPARATOR|_hashTypedDataV4|nonces\(|forwarder|execute\(.*signature' src/`
  — every place the contract accepts a signature or a forwarded call.
- For each: *who signs, what exactly, for which contract/chain, until when, how often it can be used.* That sentence, written
  per site, is the review's working document.

## Step 1 — What is signed

| Check | Lead when |
|---|---|
| Typed data (EIP-712) with a full domain: `name`, `version`, `chainId`, `verifyingContract` | raw `keccak256(abi.encodePacked(...))` digests; a domain missing `chainId` or `verifyingContract` (cross-chain / cross-contract replay) |
| Every economically relevant field is in the struct hash | `to`, `value`, `data`, `recipient`, `amount`, `token`, `deadline` or the nonce left out of the signed digest |
| Hash encoding | `abi.encodePacked` with two or more dynamic types (ambiguous boundaries; Slither `encode-packed-collision`); EIP-712 dynamic members not hashed per the spec |
| Domain separator | cached in a constructor/initializer and not recomputed when `block.chainid` changes (OpenZeppelin's `EIP712` recomputes if `address(this)` or `block.chainid` differ from the cached values) — a cached separator survives a chain fork and signatures validate on both chains |

## Step 2 — Replay protection

- **Nonce:** per-signer, consumed on success, and part of the signed digest. A nonce keyed by something the signer does not
  control, or one that is checked but not incremented on every code path (early return, `try/catch`), is a lead.
- **Deadline:** present, compared with `block.timestamp`, and signed. Missing deadline = a stale signature valid forever.
- **Cross-function replay:** two functions that accept the same typehash let a signature for one execute the other.
- **Signature as identifier:** a mapping keyed by `keccak256(signature)` for "already used" is bypassable through
  malleability (below); key by the digest or nonce.
- **Cross-chain:** `chainId` in the domain; and `verifyingContract` so a proxy's signatures do not authorize a clone.

## Step 3 — ECDSA pitfalls

- `ecrecover` *returns the zero address on error*.
  A check `recovered == authorizedSigner` where `authorizedSigner` can be `address(0)` (unset role, uninitialised owner) accepts
  an invalid signature. Require `recovered != address(0)`, or use a library that reverts (OpenZeppelin `ECDSA.recover`).
- **Malleability:** for each valid `(r, s, v)` there is `(r, n - s, v ^ 1)` with `n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`.
  A low-`s` rule (`s <= n/2`, EIP-2) removes the twin; OpenZeppelin's `ECDSA` rejects high `s` (`ECDSAInvalidSignatureS`). Raw
  `ecrecover` does not.
- Signature length/`v` handling (65 bytes; `v` of 27/28) and compact (EIP-2098) forms when the contract parses
  signatures by hand.

**Local proof (Foundry):**

```solidity
function _signed(uint256 deadline) internal returns (address signer, uint8 v, bytes32 r, bytes32 s) {
    uint256 pk; (signer, pk) = makeAddrAndKey("signer");
    bytes32 digest = vault.withdrawDigest(signer, 1 ether, vault.nonces(signer), deadline);   // the contract's own digest function
    (v, r, s) = vm.sign(pk, digest);
}
function test_positive_firstUseSucceeds_replayReverts() public {
    (address a, uint8 v, bytes32 r, bytes32 s) = _signed(block.timestamp + 1 days);
    vault.withdrawBySig(a, 1 ether, block.timestamp + 1 days, v, r, s);                       // positive control
    vm.expectRevert(); vault.withdrawBySig(a, 1 ether, block.timestamp + 1 days, v, r, s);   // same-chain replay
}
function test_malleatedTwinRejected() public {                                                // fresh setUp: nonce unspent
    (address a, uint8 v, bytes32 r, bytes32 s) = _signed(block.timestamp + 1 days);
    bytes32 N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    vm.expectRevert();
    vault.withdrawBySig(a, 1 ether, block.timestamp + 1 days, v == 27 ? 28 : 27, r, bytes32(uint256(N) - uint256(s)));
}
function test_otherChainRejected() public {                                                   // fresh setUp again
    (address a, uint8 v, bytes32 r, bytes32 s) = _signed(block.timestamp + 1 days);
    vm.chainId(block.chainid + 1);
    vm.expectRevert(); vault.withdrawBySig(a, 1 ether, block.timestamp + 1 days, v, r, s);
}
```
(`vm.sign`, `vm.chainId`, `vm.expectRevert`, `makeAddrAndKey`: forge-std.) Each case is its own test so a revert is
attributable to the control it targets: the replay in the first test spends the nonce, so the twin and chain-id cases
run on a fresh `setUp`. The first call is the positive control; each `expectRevert` is a negative control and in the
real suite names the contract's specific error so an unrelated revert cannot satisfy it. A vulnerable build fails
exactly the line that shows the flaw.

## Step 4 — Contract signers, permits, delegated execution

- **EIP-1271**: `isValidSignature(bytes32,bytes)` must return the magic
  value `0x1626ba7e`. Leads: a verifier that treats any non-reverting call as success, checks the return incorrectly, or
  passes an attacker-chosen "wallet" address (the attacker's contract returns the magic value for everything). The wallet's
  verdict can change over time (owner rotation), so a stored 1271 approval is not a permanent one.
- **Permit (EIP-2612):** `permit` followed by `transferFrom` in one transaction
  reverts if a mempool observer front-runs the `permit` (nonce consumed): the integration should tolerate a failed `permit`
  when the allowance is already sufficient. Tokens without `permit` that silently succeed through a fallback are the
  inverse trap.
- **Signature-granted spending** (`permit`, Permit2 `PermitTransferFrom`/witness, EIP-3009
  `transferWithAuthorization`): one typed-data signature moves tokens later, so read who may spend (`spender`; `to` in
  EIP-3009), the amount, `nonce`, the expiry (`deadline`; `validBefore`) and any witness in what the front end asks for.
  Leads: unlimited value or a far expiry; an integrating contract that takes `from` from its caller while users hold
  approvals to it; a Permit2 transfer whose recipient or intent is not in the witness (the plain `PermitTransferFrom`
  signs token, amount, spender, nonce and deadline, never the recipient: the spender picks it); a contract that calls
  `transferWithAuthorization` where `receiveWithAuthorization` (payee must be the caller) stops a front-runner spending
  it outside the contract's flow. Test locally with a stranger submitting the signature first and with another
  recipient; read standing approvals with `cast call <token> "allowance(address,address)(uint256)" <owner> <spender>`. An
  unlimited allowance to the Permit2 contract itself is how Permit2 is used: read the allowances it holds in turn.
- **EIP-7702 authorizations** (Final): tuples `[chain_id, address, nonce, y_parity, r, s]`
  signed over `keccak(0x05 || rlp([chain_id, address, nonce]))`; `chain_id` may be `0`, which makes the authorization valid on any chain.
  The EIP's own security notes require delegate contracts to implement and sign over replay protection (a nonce), guard
  against front-running of initialization (code is set without running init code), and manage storage across re-delegations.
  Review any in-scope delegate/wallet contract against that list; require a signature over its initialization parameters
  (`skill_ref('web3-methodology', 'evm-access-upgrade')` § An EOA with a delegate).
- **ERC-2771 meta-transactions**: the recipient appends the sender to
  calldata and trusts one forwarder. Leads: a trusted forwarder that does not check the signature/nonce itself, forwarders
  settable by anyone, and `multicall`-style delegatecalls into self that let a caller supply the appended sender bytes; check
  the OpenZeppelin security advisories for the library version in scope.
- **ERC-4337 accounts** (Final): `validateUserOp` callable only by the EntryPoint; the signature must bind to the `userOpHash`
  (chain and EntryPoint included); paymaster validation cannot be griefed into reverting after the fee is committed.

## Step 5 — Privileged-transaction design (multisig, timelock, admin keys)

The question: for each power found in the authority table, *what does it take to execute it, and can that be bypassed?*

| Control | Read | Lead when |
|---|---|---|
| Safe multisig | `cast call <safe> "getThreshold()(uint256)"`, `"getOwners()(address[])"`, `"nonce()(uint256)"` (read-only, declared RPC); `execTransaction` takes an `operation` of Call or DelegateCall | threshold 1 or low relative to signers; owners that are contracts the team does not control; unexpected enabled modules (modules execute without the threshold) or guards |
| Timelock | minimum delay, who may propose/execute/cancel, admin role of the timelock itself | the timelock is *not* the owner of the thing it is meant to delay; a second path (an EOA admin, `delegatecall` upgrade, emergency role) skips it; delay shorter than the exit window users need |
| Role separation | pauser vs upgrader vs fee-setter vs oracle-setter held by distinct parties | one key holds every role; the pauser can also drain |
| Deployer/admin key hygiene | repo history, deploy scripts, `.env.example`, CI secrets | a key committed or a script that broadcasts with `--private-key` as a CLI argument (shell history) |
| User-side signing prompts (dApp front end) | the typed data/transactions the front end asks users to sign | opaque hash signing (`eth_sign`-style), unlimited `approve`, `setApprovalForAll` to an unvetted operator, no simulation shown; hand the front-end surface to `skill_load('web-client-side')` |

Where the signers' screen, a set of off-chain verifiers or a long-lived pre-signed transaction is the control, continue
in `skill_ref('web3-methodology', 'signer-and-verifier-trust')`.

Everything in the Read column is a read-only RPC query through a declared endpoint, or a read of deployment scripts. Findings
state the *precondition*: which party would have to be compromised or malicious, which turns a "centralization risk" into a
specific, ranked trust assumption. The program's severity rules decide whether trust-assumption findings are in scope
(`skill_ref('bugbounty-methodology', 'ineligible-classes')`).

## Negative controls and false positives

- A signature without a nonce that authorizes an *idempotent* action (setting a value to the same value; claiming a
  one-shot airdrop recorded by a claimed-bitmap) is not replayable in effect: show the second call changes nothing.
- A missing `chainId` on a contract deployed to one chain, with no fork or redeploy plan, is a hardening note, not a
  replay finding; state the deployment set from the config.
- A 1-of-N Safe that is a deliberate hot wallet with caps and a separate treasury is design; confirm the caps in code.
- `permit` front-running is griefing, not theft: rate it accordingly.

## Evidence and completion

Evidence: the per-site "who signs what" sentences, each local test with its positive and negative controls, read-only Safe/
timelock queries with block numbers, secret-hygiene findings with paths (never the key). Complete when every signature
acceptance site has its replay, malleability, zero-address and domain checks answered, and every privileged function has a
recorded execution path (multisig/timelock/EOA) with its bypass question answered.
