# Code Audit Business Logic — Invariants and the State-Transition Table

Scope/ROE and severity caveats: see `code-audit-methodology`.

Business logic asks **what must always be true, and which sequence of individually-legal operations makes it
false**. Build an invariant list and a state-transition table from the **write paths**, not the API
documentation.

## Scope

- The state-transition table
- Server-derived vs client-supplied authority — and the line against mass assignment
- Read-check-write outside a transaction
- Idempotency-key binding
- Alternate paths to the same write
- Money and numeric handling, as review questions

## The state-transition table

Pick the entity that carries value — order, invoice, subscription, wallet, approval,
invite — and read every write to its state field. One row per transition:

| # | Transition (`file:line` of the write) | Who may initiate | Required prior state | Server-side evidence | Atomic with the check |
|---|---|---|---|---|---|
| A | `pending → paid` (`billing/webhook.py:88`) | the payment provider, via signed webhook | `pending` | provider charge id, re-fetched | yes — guarded `UPDATE` |
| B | `pending → paid` (`tasks/reconcile.py:41`) | the worker | *none checked* | the queue message's `amount` field | no — read, then write |
| C | `shipped → pending` | — | should be unreachable | — | — |
| D | `draft → approved` (`approvals/views.py:204`) | any user with `approver` | `submitted` | — | yes |

- **One row per write site, not per documented transition.** Two rows for the same transition with
  different columns (a *second* implementation of "mark paid") is the highest-yield shape; enumerate them
  with the cross-caller sweep in `references/poc-bar-sweep-recording.md`.
- **A blank "required prior state" is a claim to test.** A write that sets the new state
  without reading the old permits every transition, including replay of a completed step
  and skipping straight to the final state.
- **"Server-side evidence" is what justifies the transition.** If it holds a request or
  message field rather than something re-fetched from an authoritative record, see the
  next section.
- **Write the unreachable rows too** (row C): an asserted impossibility is an exhaustiveness claim that
  makes a neighbouring finding's impact true, as with `authz-mechanism-mapping.md`'s "skipped when: never".
- **Separation of duties.** On any approval-shaped transition, can initiator and approver
  be the same principal, and does the *code* check it or only the UI?

## Server-derived authority, and where this is not mass assignment

Mass assignment (*the binder accepted a field it should not have*: `$guarded = []`, a missing `permit`, a
`**request.json` splat) is catalogued in the `code-audit-languages` references and owned by `web-injection-other`. This
section asks **which fields must be server-derived and never accepted from a caller at all**, whatever the
binder does; a perfectly-configured allowlist that includes `total` fails it.

Build the list from the invariants. The recurring members:

```
price  total  discount  tax  currency  balance  credit  commission
role  permissions  ownerId  tenantId  organizationId
status  state  approved  isPaid  isVerified  emailVerified  plan  expiresAt
```

For each, find every write and ask where the value came from. The finding shape is a value that
*round-trips*: the server computes it, sends it to the client, and accepts it back (a checkout that returns
a quoted `total` then charges `req.body.total`).

```bash
rg -n --no-heading \
  '(req|request)\.(body|json|data|params|query)[.\[]+["'\'']?(total|price|amount|role|status|tenant_?id|owner_?id|is_?admin|approved|balance)' \
  /workspace/<name> -g '!**/test*/**' -g '!**/node_modules/**' -g '!**/vendor/**'
```

Check the inverse too: a field correctly rejected on the main API and accepted on the
import endpoint, the bulk update, the admin form or the queue consumer.
→ `references/entrypoints-async-operational.md`

## Read-check-write outside a transaction

The check and the write are two statements; two concurrent requests interleave between
them, both pass, both write, the invariant breaks.

```python
row = db.query("SELECT balance FROM accounts WHERE id=%s", (aid,))
if row.balance >= amount:                      # check
    db.execute("UPDATE accounts SET balance=%s WHERE id=%s",
               (row.balance - amount, aid))    # write, from the stale read
```

Safe is one statement, guard in the `WHERE`, zero affected rows treated as a rejection:

```sql
UPDATE accounts SET balance = balance - :amount
 WHERE id = :id AND tenant_id = :tenant AND balance >= :amount;
```

Audit questions: is there a transaction at all, and at what isolation level
(read-committed does not prevent this); is there a row lock (`SELECT ... FOR UPDATE`,
`with_for_update()`, an optimistic version column); is the affected-row count inspected,
or is a zero-row update silently treated as success. Then the same question one layer out
— two services enforcing a shared quota from their own copies of the count is the
distributed version, and no local lock fixes it.

High-yield subjects: wallet debits, inventory decrement, coupon redemption, referral
credit, withdrawal, seat allocation, and **one-time tokens validated and consumed in
separate statements** (password reset, magic link, invite acceptance, MFA recovery code).
→ `skill_ref('code-audit-languages', 'lang-go')` for `-race`, which finds the in-process variant mechanically

Exploiting a confirmed race is `web-business-logic` (`skill_ref('web-business-logic', 'timing-race')`).

## Idempotency and replay

Retries come from browsers, clients, at-least-once brokers and payment providers re-POSTing. Ask what the
key is **bound to**:

- The key must bind actor, operation *and* normalized payload. Bound to nothing but
  itself, a replay with a different amount succeeds under the original key; scoped
  globally rather than per-actor, one tenant collides with another.
- Reuse with a *different* payload must fail loudly, not silently return the first result.
- The stored result and the state change must commit together. Stored afterwards, a crash
  between them turns the retry into a second execution — the previous section's bug with
  the window widened to a whole request.
- Ask what happens after key expiry, and whether expiry outlasts the retry horizon of
  every client that calls it.
- Signed or timestamped requests need a replay window and a nonce store, or the signature
  is a bearer token that never expires.

## Alternate paths to the same write

An invariant enforced at one entry point is not enforced. Before writing "the transition is guarded",
enumerate other ways to reach the same write: an older API version still routed, a bulk/import endpoint,
an admin form, a queue consumer, a reconciliation job, a GraphQL mutation beside the REST route.

This is the cross-caller sweep applied to a state mutation (`references/poc-bar-sweep-recording.md`), grepping
the *field name* rather than the service class. Split writers by guard: same, weaker, none; the widest guard
is the effective policy and the finding.

On a `module-<name>` surface, `gate_census(repo, path="<the module's directory>")` lists the
module's entry points with their write sinks: each write is a row of the table, and a file
it counts writing with no authorization idiom is where to look for a writer behind no guard
(`references/authz-mechanism-mapping.md`, "The gate census").

## Money and numeric handling

What type carries money end to end, and does it change (integer
minor units in the database, float in pricing, decimal in the report)? Where does rounding
sit relative to multiplication and tax, and do two services round alike? Are negative and
zero quantities rejected, and is a negative meaningful anywhere (a refund path reached
with a positive-only assumption)? Can `quantity × price` overflow before it is checked
against a limit? Is the quote's currency checked against the charge's? On refund, is the
*cumulative* refunded amount compared against the captured amount, or only this one?
→ `skill_ref('code-audit-languages', 'lang-c-cpp')` for the integer-overflow half; `web-business-logic`
(`skill_ref('web-business-logic', 'payment-checkout')`) for exploitation

## Recording it

The transition table and invariant list are recon artifacts in `recon/` with the provenance block on top,
reused by every later hypothesis on that entity; point a re-spawned handler at the path:

```
record_map(components=[{"component": "<path>", "note": "order state-transition table + invariant list: recon/<name>-invariants.md"}])
```

Each finding quotes a row and the invariant it breaks: "row B writes `paid` with no prior-state check and
no transaction, so *cumulative captured ≥ cumulative credited* fails under concurrent redelivery", not
"Race condition in billing".

## Next steps

- Proving the window and sweeping the other writers → `references/dynamic-verification.md`, `references/poc-bar-sweep-recording.md`
- Writes reachable from a consumer, job or webhook rather than a route → `references/entrypoints-async-operational.md`
- Per-operation writes behind one connection-level check → `references/entrypoints-rpc-realtime.md`
- Who may initiate a transition, as an enforcement question → `references/authz-mechanism-mapping.md`
- Whether a transition was guarded differently in another release → `references/patch-diff-version-matrix.md`
- Exploiting a confirmed class → `web-business-logic` (payment, timing-race, limits-workflow), and `web-injection-other` for the mass-assignment neighbour
