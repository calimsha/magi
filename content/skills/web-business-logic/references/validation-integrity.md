# Data Validation, Request Forging & Integrity Checks

## Business Logic Data Validation (WSTG-BUSL-01)

Objective: confirm data is validated for *logical* correctness, not just format (a valid-format SSN can still be nonexistent or wrong-region).

Look at **hand-off points between systems**: a value validated by the frontend can reach a backend/partner system unvalidated if the hand-off trusts the frontend:
```
E-commerce: in-stock items ship from your warehouse; out-of-stock items trigger a partner-fulfillment call. Can an in-stock request be modified in-flight to route through the partner path, getting a partner to ship without your payment gate?
```
Test method: proxy every POST/GET for hand-off points (cost, quantity, identifier fields crossing a system boundary), feed each logically-invalid-but-format-valid data (a nonexistent SSN, an out-of-range correctly-formatted ID) and confirm the backend rejects it.

**A rule on one write path only**: the registration form checks a domain, length or range and the profile edit, import or API does not. Send the refused value by every path that writes the field. Access granted by email domain: `skill_ref('web-identity', 'provisioning')`.

## Ability to Forge Requests (WSTG-BUSL-02)

Objective: bypass the GUI and submit values it would never let you construct: guessable parameters, or debug/dev functionality left reachable in production.

**Guessable value**: a hidden field tracks whether a one-time discount was applied (`discountUsed=1`); resubmitted as `0`, the discount reapplies.

**Hidden functionality**: a dev/test-only field left in production (e.g. a game's "jump to level N" flag), found by diffing what is transmitted against what the UI exposes.

Test method: proxy traffic for values incrementing at a regular interval or otherwise predictable, and for field names suggesting debug/test/internal purpose; tamper and observe.

## Integrity Checks (WSTG-BUSL-03)

Objective: confirm the server re-validates anything the client presents as "non-editable" (dropdowns, hidden fields, disabled inputs); that is a browser-UI property, not a security boundary.

**Privilege implied by field visibility**: an admin-only UI shows username/password fields for changing *other* users' passwords; a non-admin who submits those field names via proxy may be processed as admin if the server infers authorization from field presence rather than the session role.

**Unauthorized resource via dropdown**: a projects dropdown lists only accessible projects; submit the name of a restricted project directly and check whether the server authorizes independently.

**The application's own encryption as an oracle**

**Signal:** opaque block-aligned values, one built from input you send (a notice such as `Invalid email address: <yours>`, set as a cookie and printed on the next page) and one that identifies you (remember-me).
**Test:** with your accounts:
1. put the identity cookie in place of the printed one and read its format (`user:timestamp`);
2. send `<second-user>:<timestamp>` as your input and take the ciphertext;
3. where a fixed prefix precedes your text, pad until prefix plus padding fills whole blocks (8 or 16 bytes), decode the value and cut that many bytes off its very front, any IV included, then encode it again (ECB, or CBC with the IV in front, decrypts the rest; CBC with an IV kept elsewhere garbles the first block left, and the user name in it).

**Proof:** a session as your second account from a value you assembled; an administrator's or another user's needs the operator's approval.
**Not it:** a separate key per use (the swapped cookie is refused). A MAC stops the cutting, not the swap of a whole value: without a prefix the forgery still stands.

Also in scope: **log integrity**: can a user read, write, or delete audit/log data? Compromised logging undermines every other finding's evidence.
