# Signers and Verifiers Outside the Code

Review what a signer sees, who attests a message, how long a signed
act lives and where keys come from. Operator-provisioned tools used here: check `command -v cast`, `command -v solana`,
`command -v forge`. Every step here is a read through a declared RPC endpoint or a local test; nothing is signed with a
live key or sent.

## The bridge's verifier set

**Assumption:** the bridge contract validates the message. It validates that the configured verifiers
attested it; the configuration, often per pathway, is the security.
**Signal:** a cross-chain token or app (LayerZero OApp/OFT, Hyperlane, CCIP, Wormhole); a custom verifier config; one
contract holding the locked supply of many chains.
**Where:** for LayerZero v2, the receive library's `UlnConfig` on the destination chain, which decides what is accepted;
`delegates(address)(address)` on the endpoint; the send side only tells which verifiers are paid to attest. The
application or its delegate changes the configuration, and a field the application leaves unset follows the protocol's
default, which the protocol can change.
**Test (read-only; config type 2 is the ULN config):**

```bash
cast call <EndpointV2> "getReceiveLibrary(address,uint32)(address,bool)" <oapp> <srcEid> --rpc-url "$DECLARED_RPC"
cast call <EndpointV2> "getConfig(address,address,uint32,uint32)(bytes)" <oapp> <lib> <srcEid> 2 --rpc-url "$DECLARED_RPC"
cast abi-decode "f()((uint64,uint8,uint8,uint8,address[],address[]))" <bytes>
# confirmations, required count, optional count, optional threshold, required DVNs, optional DVNs (defaults already merged in)
```

A message needs every required verifier plus the threshold of optional ones: add the two. Then ask who operates each
verifier and whose RPC nodes it reads.
**Proof:** one verifier, or one operator behind several, can attest a forged message (the sum is one, or one party
holds enough of them).
**Not it:** one required plus independent optional verifiers with a threshold of one or more; a light-client verifier.
**Siblings:** an issuer admitted by a reputation score: `references/evm-access-upgrade.md` § A trust score compared with a minimum nobody set.

## What the multisig signers see

**Assumption:** the transaction shown on screen is the one signed. The interface is served by someone else;
the signature covers a hash, and a hardware wallet may show only that.
**Signal:** upgradeable or enabled-module Safe controlling funds; signers who confirm from one web interface; a
`DelegateCall` proposal; a recent implementation change.
**Where:** `operation` (1 is DelegateCall, which can overwrite the proxy's implementation slot), the `to` contract's
code and verification, modules, guard, slot 0 (the implementation).
**Test (read-only):** recompute the hash from the decoded fields, off the interface that proposed it, and compare with
what signers are asked to sign. Read slot 0 first: the Safe's own `getTransactionHash` runs in that implementation, so
it is evidence only when the implementation is a known release.

```bash
cast call <safe> "getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)(bytes32)" \
     <to> <value> <data> <operation> <safeTxGas> <baseGas> <gasPrice> <gasToken> <refundReceiver> <nonce> --rpc-url "$DECLARED_RPC"
cast storage <safe> 0 --rpc-url "$DECLARED_RPC"    # current implementation
```

**Proof (as a control gap):** no independent decoding or hash check, or a queued DelegateCall to unverified code.
**Not it:** a proposal whose hash, target code and operation match the stated change; a batch, which is a DelegateCall to
Safe's published MultiSend contract (decode each inner call before calling it benign).

## Solana: signatures that do not expire

**Assumption:** an ordinary transaction dies with its recent blockhash, so approvals must be gathered at the
time of the act. A durable-nonce transaction uses a stored nonce instead: signed now, it can be submitted months later.
**Signal:** nonce accounts whose authority is a multisig member or admin; a multisig "migration" that lowers the
threshold or removes the timelock; signers asked to sign outside the usual flow.
**Where:** transactions beginning with `AdvanceNonceAccount`; System-program accounts of 80 bytes (the authority sits
at byte offset 8).
**Test (read-only):** `solana nonce-account <pubkey> --url "$DECLARED_RPC"`; scan signers' recent history for
`InitializeNonceAccount` and `AdvanceNonceAccount`.
**Proof:** live nonces through which earlier signatures can still execute, until the nonce is advanced, its authority
changed or the account closed. That a signature was already collected cannot be seen on chain: report the exposure.
A lowered threshold means fewer such signatures suffice. Whether changing members or threshold voids what was signed
before is the multisig program's rule (Squads v4 marks earlier transactions stale): read it in its source.
**Not it:** a nonce account for a known offline-signing process whose authority is rotated after use.

## Key generation with a fallback

**Assumption:** a wallet's or device's keys come from the hardware random generator. A build flag tested
with `#ifndef` is "set" even when defined as `0`, or an error path links a software generator seeded with little.
**Signal:** wallet, firmware or keeper source in scope that creates seeds or nonces.
**Test (source and build config):** trace the random call that creates a key to the symbol actually linked; check
whether the flag's value or only its presence is tested; fail the hardware call in a local build and see whether
generation continues.
**Proof:** a key path reaching a non-cryptographic or low-entropy source. **Not it:** a fallback that aborts. Never test
against a funded wallet or derive anyone's key.

## Completion

Each power over funds or upgrades names who attests it, what they can check for themselves and how long a signed act
stays usable, with the block or slot of every read. These findings are trust assumptions: state which party must fail,
and check the program's rules on whether that is in scope.
