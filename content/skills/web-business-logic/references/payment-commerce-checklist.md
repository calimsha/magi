# Payment Functionality — Commerce, Ticketing and Benefits Checklist

Checklist continuation of WSTG-BUSL-10; the integration/PCI framing and checkout-tampering procedures are in `skill_ref('web-business-logic', 'payment-checkout')`.

## Commerce, ticketing and benefits checklist

Money and entitlements move through a few state transitions (cart → order → paid → fulfilled → refunded; request → eligible → approved → granted). **Order the work this way**: first map, per business module, every place money or an entitlement changes (price set, payment recorded, state advanced, credit issued, stock moved, right granted) and which request or source line does it; then test each transition for who may fire it, from which state, how many times and on whose numbers.

Test every entry on **objects you created** (own customer, order, ticket, voucher, case) in the smallest amount the flow allows. Read the object, change it, read it again, keeping the first read as its own command (`web-methodology`, `effect-proofs`). Each entry ends with the negative control showing what a sound flow does.

1. **Payment recorded on the caller's word.** **Question:** can the caller mark an order paid by naming a method that
   needs no processor (cash, cheque, transfer, "on account")? **Vulnerable:** the checkout request carries
   `method=cash` or `paid=1` and the order flips to paid with no staff step; in source, a branch that sets
   `status = paid` when the method is not a card. **Test:** on your own order, post the non-card method as the
   ordinary customer role; read the order before and after. **Negative:** the order stays pending, or the request is
   refused for a non-staff role; the same call by a staff account is the intended path, so compare the two.
2. **Provider notifications accepted without verifying the sender.** **Question:** does the payment, signature or
   e-mail provider's callback prove it came from the provider? **Vulnerable:** the callback URL is public, the body
   names an order and a status, and no signature, shared secret, source check or server-to-provider lookup is
   made; in source, the handler reads `status` from the body and updates the order. **Test:** post a notification for
   your own pending order, with no signature and then with a wrong one; read the order. Do not replay real
   provider traffic. **Negative:** both are refused with the same answer, and the order only changes after the
   server asks the provider itself.
3. **Price, quantity, discount, payer, beneficiary, tariff or audience taken from the request.** **Question:** which of
   these does the server re-read from its own record at the moment of purchase? **Vulnerable:** hidden or extra
   fields (`price`, `unit_price`, `discount`, `member_id`, `tariff_id`, `audience`) are stored as sent; source
   assigns request fields onto the order or line wholesale. **Test:** add one parameter at a time to a request for
   your own order, with a value you can recognise (`price=0.37`), then read the total and the recipient.
   **Negative:** the field is ignored and the server's price, tariff and payer come back unchanged.
4. **State forced by a client flag after validation.** **Question:** after the server validated the order or case, can
   a later request set its state? **Vulnerable:** a `status`, `validated`, `confirmed` or `step` field accepted on the
   update call, or a final page that trusts a flag set by an earlier page. **Test:** on your own order, post the
   field to the update endpoint from a state that should not allow it; read the state. **Negative:** the transition
   is refused from that state or by that role, and the state is unchanged.
5. **The same refund, voucher, credit or approval applied more than once.** **Question:** is the total applied bounded
   by the original amount, and is the check atomic with the write? **Vulnerable:** no cumulative sum of refunds
   against the payment; a read of "already used?" followed by a separate write, so two concurrent requests both
   pass. **Test:** with a voucher or credit you created, apply it twice in sequence, then send two requests
   together (`timing-race`); read the balance and the use count. **Negative:** the second use is refused and the
   balance falls once. Use the smallest amount available.
6. **Free issue when a price field is omitted, zero or negative.** **Question:** what does the server do when the
   price is missing, `0`, empty, or `-1`? **Vulnerable:** the code treats a missing price as free, or computes a
   negative total that pays out or skips payment; `if (price)` guards that skip the payment step on a falsy value.
   **Test:** on your own order, remove the field, send `0`, then a small negative, one at a time. **Negative:** each
   is refused with a validation error, and no ticket, order line or credit is issued.
7. **Stock or capacity changed by a non-staff caller.** **Question:** who can write stock, seat count, quota or a
   capacity limit? **Vulnerable:** the inventory update endpoint checks login but not role, or accepts the quantity
   as an absolute value from any customer. **Test:** on an item you created, post a stock change as a customer;
   read the stock. **Negative:** refused for the customer, accepted for staff, and a purchase reduces stock by the
   quantity bought.
8. **Session context writable by the member and trusted later.** **Question:** the "current customer", "current sale",
   device or salesperson held in the session or a cookie: can the member set it, and does a later page trust it?
   **Vulnerable:** a selector page or parameter writes the context from a request value, and checkout, receipt or
   refund pages use it without re-checking that the caller may act for it. **Test:** with two customers you created,
   switch the context to the other from the first one's session; open a later page and read whose data it shows.
   **Negative:** the switch is refused, or the later page ignores it and uses the authenticated identity.
9. **Leftover test or maintenance pages.** **Question:** does the module ship pages named test, debug, sample, demo,
   old, tmp, maintenance or a copy of a live page? **Vulnerable:** routes or files in source with no menu entry that
   skip the checks of the real page. **Test:** list them from source or the route table and request each once as
   the lowest role; compare with the real page's answer. **Negative:** absent, or refused like the real page.
10. **Kiosk and terminal flows with a short PIN or a published identifier.** **Question:** what authenticates a kiosk,
    till or check-in screen, and is it guessable or published elsewhere? **Vulnerable:** a 4–6 digit PIN or a
    member number printed on another page, with no lockout or delay, so the space can be walked. **Test:** on an
    account you created, send a few wrong values and watch for a lockout, delay or counter, and check where the
    identifier appears on other pages; do not enumerate other people's values. **Negative:** attempts are counted and
    refused after a small number, and the identifier is not shown outside the owner's view.
11. **Workflow steps a participant can post on their own case.** **Question:** which steps belong to a reviewer or
    staff (approve, validate, reject, assign), and does the server check the role or only that the case exists?
    **Vulnerable:** the step endpoint takes a case id and accepts it from the case's own submitter. **Test:** on a case
    you created, post the reviewer's step as its submitter; read the case. **Negative:** refused, state unchanged.
12. **Eligibility checked at creation only.** **Question:** are the conditions (age, membership, quota, period,
    audience, one per person) re-checked at each later step and edit? **Vulnerable:** the check sits in the create
    handler; changing the order's category, date or beneficiary afterwards, or repeating the create with other
    values, passes. **Test:** create an eligible object, then edit it to an ineligible value through the update
    call; read it. **Negative:** the update re-runs the same check and refuses.

A flaw seen in one module is usually a missing shared check; look for the same shape in sibling modules and record one pattern with its instances.
