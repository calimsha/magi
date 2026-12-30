---
status: accepted
---

# A credential's row holds the decisions that stand, and a test account takes its fixture's

A recorded credential is used only as a decision allows. The guard of the workers' commands reads that decision from
the credential's row in the ledger, so what is written there binds every later use. A denial the policy gave to one
request would, once written there, bar the credential for good without anyone having been asked. A test account a
handler creates raises the opposite problem: the operator could be asked about its creation, its being put in use and
its first use.

## Decision

**The policy's denial of a use is that gate's alone.** The credential stays undecided, and the next use asks again.
What its row keeps is an approval, whoever gave it, and the operator's denial. The denial of a test account is kept
too, whoever gave it.

**The operator turns a decision made at a gate by that gate**, with `approve --opening` or `deny --opening` on the
`cred-use` or `account` gate that names the credential. The gate and the row change in one write.

**A test account takes the decision on its fixture** (ADR-0022). The first record of the account may name the fixture
it is. When the pass comes to decide on the account, it takes the last word on that fixture's state changes, the
operator's before the policy's. A denial goes to every account recorded as that fixture, an approval to the first of
them. The pass still writes the account's gate, opened, decided and closed at once, so that the operator has a
decision to turn. An account that names no such fixture waits for a decision of its own.

## Considered options

- The policy's denial kept on the credential until the operator turns it: a handler that used the credential before it
  asked would find its later request refused, with nothing pending for the operator.
- One `account` gate for every test account: the operator would answer once about the creation and again about the
  account.
- The fixture's approval written to the account with no gate: the operator would have nothing to deny it by.
- An approval carried and a denial not: an account whose creation the operator denied could then be approved by a
  policy.
- Only the operator's approval carried: where the policy creates accounts with nobody asked, an unattended run would
  deny the use of each.
- A tighter tie between the credential and the step that made it, such as the job that wrote its file: none shows what
  the credential holds.

## Consequences

No decision reads a credential's value. Which credential takes a fixture's approval therefore rests on the word of the
session that recorded it: one recorded under the wrong name is used with no question of its own. The operator ends
that by denying the account's gate.
