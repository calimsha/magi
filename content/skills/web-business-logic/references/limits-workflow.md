# Usage Limits, Workflow Circumvention & Misuse Defenses

## Function Usage-Count Limits (WSTG-BUSL-05)

Objective: confirm a function meant to run at most N times per user/transaction enforces that limit server-side.

```
Discount: apply a one-time discount, navigate BACK to discount selection (back button or direct URL) and reapply: does the backend re-check "already consumed for this transaction," or does revisiting reset the check?
```
**Only the last value remembered**: two valid codes sent alternately (`A`, `B`, `A`, `B`) may each pass the "already applied" check; so may one code in another case or with a trailing space. Read the total after each.

Test method: identify every single-use or capped function per the business docs, then build misuse cases around navigating back/forth or loading/unloading a cart, to see if the count resets without a server-side guard. Remediation: hard limits at the database/session level (mark a coupon consumed in the DB), not client-trusted counters.

**Rate limits as a control.** A per-user cap on how *often* a function runs is the same invariant as a per-user cap on *how many times* it runs: test the throttle the way the cap is tested (bounded, on your own fixture), and test its bypasses (identity rotation by header/cookie/key, route and method variants, content-type swap, batching, parallel burst). The bounded procedure and probe table are in `skill_ref('web-auth', 'credentials-lockout')` (Rate-limit and throttle bypass); the parallel-burst variant is in `skill_ref('web-business-logic', 'timing-race')`; API-wide resource limits are in `skill_ref('web-api', 'owasp-api-top10')`.

## Circumvention of Workflows (WSTG-BUSL-06)

Objective: confirm each required step gates the next, and that abandoning a workflow rolls back triggered side-effects.

**Rollback failure**: loyalty points credited mid-transaction; if the transaction is canceled before checkout, are they revoked? If not, repeatedly starting and canceling farms points.

**Re-validation gap**: a forum checks new posts against a deny-list at creation but not on edit; post a blank message, then edit in the disallowed content.

**Multi-step state-transition abuse** (APIs/microservices): workflow state is often inferred from a client-supplied parameter or spread across services rather than enforced by one source of truth, allowing skipped steps, reordered requests, replayed state identifiers, or a tampered status/phase parameter:
```
1. Map every stage of the workflow and the endpoint/params for each.
2. Invoke a later-stage endpoint without prerequisites (e.g. trigger shipment without confirmed payment; call a premium "activation" endpoint without the upgrade flow).
3. Reorder or replay captured requests out of sequence.
4. Tamper the status/phase parameter to an invalid, future, or unauthorized value.
5. Fire dependent actions in parallel to see if sequence validation can be raced.
```


## Defenses Against Application Misuse (WSTG-BUSL-07)

Objective: does the application notice and respond when probed, or can an attacker fuzz freely?

Sequence: request a file ID outside the user's role → substitute `'` for the file ID → change GET to POST → add an extra parameter → duplicate a parameter. A defended app by some point responds as to an attacker: disabling functionality, stepping up authentication, adding delays, or logging extra forensics. **No response across all of it is itself the finding.**

Watch across all other tests for changed responses, blocked requests, forced logout/lockout, and whether they are *localized* (per-field character blocking, per-account lockout) or *application-wide*. Localized defenses alone are insufficient; there is usually no defense against forced browsing, presentation-layer-only validation, repeated access-control errors, malformed JSON/XML, blatant XSS/SQLi payloads, automation-speed usage, geo/user-agent changes mid-session, out-of-order multi-stage access, or high-rate use of sensitive functions (voucher redemption, failed payments, uploads, downloads, logouts).

**UI misrepresentation / content spoofing** — user-controlled text rendered in a *trusted* UI context (a filename, label, or status shown to an admin/reviewer) can mislead a human without script execution:
```
Uploaded filename: "Payment Approved – Finance System"
```
Test: does user-controlled data appear in any privileged UI context, and could it mimic a system-generated message, approval state, or trusted label?

**Report caveat**: silent defenses (backend logging, alerting, honeypot proxying) are unobservable from the tester's side; state that instead of claiming "no defenses exist."

## Denial of Inventory (WSTG-BUSL-11)

Objective: scarce resources (appointment slots, stock, seats, rental items, quota) can be made unavailable to legitimate customers by allocations that were never paid for, verified or confirmed, while the application keeps responding normally. Relates to OWASP API6 (`skill_ref('web-api', 'owasp-api-top10')`).

Test only **designated test inventory**, agree with the owner the maximum number and duration of holds, and demonstrate on a small sample, extrapolating the effect to the full inventory in the report. Never take real scarce stock out of availability.

1. **Map the allocation lifecycle**: which request shows availability, holds, confirms and releases; at which step the item becomes unavailable (before verification, payment or confirmation?). Create and cancel one normal reservation and confirm the item returns to availability (control).
2. **Incomplete allocations**: start an allocation and abandon it; from a second account/session check whether the item is unavailable, and when (if ever) it returns. The hold duration should be bounded (typically minutes) and tied to a commitment step.
3. **Allocation-limit bypass**: reach the per-customer limit, then create another cart/order/reservation for the same item, use an alternate booking path (mobile API, partner endpoint), or open a second session. All active allocations must count together. With the owner's agreed ceiling, send a few concurrent allocations near the limit (`skill_ref('web-business-logic', 'timing-race')`) to see whether the combined total exceeds it.
4. **Release failures**: cancel or let expire, then check availability again; repeat after a failed verification or payment, a declined card and a timeout.
5. **Evidence**: the second account's view showing the item unavailable while the first account holds it, the duration until release, and the count of held units versus the stated limit.

Cleanup: release every held item and cancel the reservations; record anything the application did not return. Done when allocation, per-customer limit, alternate path and release behaviour each have a recorded result, within the agreed hold budget.
