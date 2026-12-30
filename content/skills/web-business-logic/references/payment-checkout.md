# Payment Functionality (WSTG-BUSL-10)

Objective: payment logic failures are direct financial loss or fraud.

**Integration method sets attack surface and PCI DSS scope**: redirect and IFRAME integrations fall under SAQ A (22 requirements); cross-domain POST under SAQ A-EP; backend API integration touching card data under SAQ D (329 requirements). Flag backend-API integrations as higher technical *and* compliance risk.

**Quantity tampering**:
```http
POST /api/basket/add
item_id=1&quantity=-1
```
Try negative quantities directly, via repeated removal, or via the update-quantity endpoint. If pack-size quantities are enforced by a dropdown, submit an off-list value. Also try HTTP Parameter Pollution:
```http
POST /api/basket/add
item_id=1&quantity=5&quantity=4
```
**Integer wrap**: a total kept in a signed 32-bit integer may turn negative past 2,147,483,647 (in cents, about 21
million). Compute the number of requests from the price and the largest accepted quantity, and state it in a `noise` gate
request. Then add that quantity repeatedly to your own cart and read the total: an error or a total that keeps growing
past the limit is no wrap. After a wrap, climb back to a small positive sum with cheap items. Empty the cart afterwards,
and place no order without approval.

**Price tampering** — first check whether price is in the add-to-basket request (only `item_id`/`quantity` should be client-supplied):
```http
POST /api/basket/add HTTP/1.1
item_id=1&quantity=5&price=2.00
```
If checkout hands off to a third-party gateway via a visible HTML form or IFRAME, tamper at that handoff:
```html
<input type="hidden" id="basket_total" value="22.00" />
```
Gateways commonly reject a `0.00` total but may accept `0.01`, and refund-capable ones may accept negative values; test every price field (item price, shipping, total). ⚠️ Gateways are usually third-party and out of scope: tamper with your own app's logic, but run no other attack class (SQLi, etc.) against the gateway without written approval.

**Encrypted/hashed transaction integrity** — first submit an unencrypted/unsigned request; some gateways accept it. If the flow uses public-key encryption (PayPal-style), the key may be recoverable from an app backup, a directory traversal finding, or, if the app reuses its TLS keypair, the certificate:
```bash
echo -e '\0' | openssl s_client -connect example.org:443 2>/dev/null | openssl x509 -pubkey -noout
```
If the flow uses a secure hash/HMAC instead (`md5($merchant_id . $transaction_id . $items . $total . $secret)`-style), try removing it first (same "maybe unsigned is accepted" check), then attempt to recover the secret — brute force if the hash algorithm/fields are known from gateway docs, a default secret if the app is off-the-shelf software, or direct recovery from a config/backup file if accessible.

**Currency tampering**: if the price resists tampering but the currency selector doesn't, switching currency on a fixed number (paying "10" USD instead of GBP) can give a favorable price.

**Time-delayed / stale-price requests**: on price-volatile items (commodities, crypto), initiate a buy/sell, freeze the request in a proxy, wait, and release only if the price has since moved in your favor — exploitable whenever price is either embedded directly in the request or tied to something else in the request (session/transaction ID) rather than being freshly re-fetched server-side at completion time.

**Discount code checks**: guessability (`TEST`, `TEST10`, `SORRY10`, company name, incrementing suffixes), brute-force protection, stacking codes, reusing a single-use code, SQL wildcard injection (`%`, `*`) in the code field, codes exposed in page source or hidden fields.

**Value loop**: a discount, bonus or cashback that applies to stored value (gift card, top-up, store credit) creates
money: buy at the reduced price, redeem at face value, repeat. With approval for the purchase, prove one turn on your own
account (the balance rose by more than was paid), compute the rest without running the loop, and name the credit for the
owner to reverse.

**Breaking multi-stage payment flows**: modify shipping address *after* billing (to change shipping cost), remove basket items after shipping details lock (to dodge a minimum-order threshold), modify basket contents after a discount code was validated against the *original* contents, or after checkout nominally completed. If the flow redirects to a third-party gateway and a client-reachable `success.php`/`failure.php` callback marks the order paid, check whether the app validates payment success with the gateway server-side or trusts arrival at `success.php`: force-browsing to it with a plausible transaction ID may mark an unpaid order paid, and repeated hits may double-process it.

**Transaction-fee economics**: merchants pay a per-transaction fee; an arbitrary-amount payment field (donations) without a minimum can drive fees above the payment received. Check for an enforced minimum.

**Test card numbers on production**: gateway-published test cards (Adyen/Globalpay/Stripe) should work only on sandbox; try them on the live checkout and confirm rejection.

**Source-equals-destination**: a transfer to the originating account must not credit value without a debit.

**Two-step (initiate + confirm) payment abuse**: initiate two separate payments, then confirm them individually — verify that limit/balance checks (daily caps, sufficient-balance checks) are re-validated at confirmation time and not just at initiation, since skipping re-validation at confirm-time can produce negative balances or bypassed limits.

**Adding items after payment initiation**: initiate payment, then add further items to the cart before confirming — check whether confirmation marks the *newly added* items as paid too.

**Race conditions (TOCTOU)** — check-then-act on shared state (balance, inventory, single-use tokens) without synchronization; method and proof in `references/timing-race.md`:
```bash
# Fire 20 near-simultaneous redemption attempts at a single-use coupon
for i in $(seq 1 20); do
  curl -s -X POST https://example.com/api/redeem-coupon \
    -H "Cookie: session=USER_SESSION" -H "Content-Type: application/json" \
    -d '{"code":"SINGLE-USE-CODE"}' &
done
wait
```
For precise simultaneous release, use Burp Turbo Intruder's gate mechanism to queue all requests and fire them at once:
```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint, concurrentConnections=20,
                            requestsPerConnection=1, pipeline=False)
    for i in range(20):
        engine.queue(target.req, gate='race')
    engine.openGate('race')
```
High-value race targets: concurrent payment-confirmation requests for one order (duplicate processing), payment-gateway callback replay/flooding (duplicate fulfillment or balance inflation if not idempotent), balance operations (N concurrent requests each spending the *full* balance: does the total debited exceed the starting balance?), one-time tokens (coupon/invite/reset). Indicators: multiple successes for a single-use action, negative balances, over-capacity allocation, duplicate side effects (double emails, double charges). Remediation: row-level locking (`SELECT ... FOR UPDATE`), optimistic locking via version columns, mandatory idempotency keys on state-changing requests, atomic token invalidation (`DELETE ... RETURNING *`).

**Multi-input bulk-payment abuse**: in batch credits/debits, check whether negative line-items yield a batch total validated as positive while accounts still receive incorrect amounts:
```
account_id_1 = $5
account_id_2 = -$4
Total = $1 paid, but $5 credited to account_id_1
```

**Testing logistics**: use real test-card details where possible, log every order so it can be canceled/refunded, and coordinate with the client before actions that can't be undone (goods dispatched from a warehouse).

Companion reference: `skill_ref('web-business-logic', 'payment-commerce-checklist')`.
