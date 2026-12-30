---
name: web-business-logic
description: "Test web business workflows, payments, file uploads and usage limits for integrity failures, races and process bypasses. OWASP WSTG Business Logic testing (WSTG-BUSL-01–11) — business-logic data validation, request forgery via guessable/hidden fields, integrity checks on non-editable controls, process-timing side channels, race conditions/TOCTOU (HTTP/2 single-packet and HTTP/1.1 last-byte sync, connection warm-up, multi-endpoint and partial-construction races, rate-limit bypass via parallelization, Turbo Intruder and Burp parallel send), function-usage-limit bypass, workflow circumvention, denial of inventory, unexpected/malicious file upload (web shells, filter evasion, IIS traversal-write to webroot, zip slip, symlink, zip bombs), and payment abuse (price/quantity tampering, discount codes, payment races, flow skipping). Use for manual, application-specific testing that scanners can't do — requires understanding the target's business rules."
cwe: [CWE-362, CWE-434, CWE-770, CWE-840]
---

# Web Business Logic — Business Logic Testing

Confirm scope before running anything active — file upload tests (zip bombs, malware EICAR files, web shells) and payment tests (real transactions, even small ones) need explicit authorization; clean up uploaded artifacts and cancel/refund test transactions afterward.

## Scope

- **Data validation / integrity** — business-logic data validation, request forgery via guessable/hidden fields, integrity checks on non-editable/hidden controls.
- **Timing / races** — process-timing side channels + transaction-window abuse, race conditions/TOCTOU limit-overrun (rate-limit bypass via parallelization, HTTP/1.1 last-byte synchronization, HTTP/2 single-packet attack, Turbo Intruder).
- **Workflow** — function-usage-limit bypass, workflow circumvention + state-transition abuse, active-defense/misuse detection.
- **File upload** — unexpected file type, malicious file upload (web shells, filter evasion, zip slip, symlink attacks, zip bombs).
- **Payment** — price/quantity tampering, discount codes, payment-specific races, payment-flow skipping.

## Approach

Understand the *intended* workflow first, so that an unintended path producing an unintended result is recognized. If the business rules aren't known, have the client walk through the intended workflow first. Framing questions: what if step 1 is followed directly by step 3? What if a multi-step transaction is abandoned partway; are side effects (loyalty points, reserved inventory) rolled back?

Tools are observation/tampering aids only: intercepting proxies (Burp/ZAP), HTTP-tampering extensions; the testing is manual.

## Using the references

| Area | Reference |
|---|---|
| A type of business object (an order, a coupon, a member): which of five questions apply to it (rights, server-set values, steps, amounts, one-use values), then working them on objects of your own | `references/operations.md` |
| A value valid in format but not in sense (BUSL-01), a guessable or debug field (BUSL-02), a hidden, disabled or dropdown value the server may not recheck (BUSL-03), an encrypted cookie built from your input | `references/validation-integrity.md` |
| A once-only or balance-bound action (coupon, withdrawal, PIN cap), an answer whose time varies (BUSL-04): single-packet/last-byte bursts, multi-endpoint, partial-construction and session-state races, more attempts than one packet carries | `references/timing-race.md` |
| A use-count or rate limit, coupons that alternate or stack (BUSL-05), steps to skip, reorder or abandon (BUSL-06), abuse nobody blocks (BUSL-07), stock held without paying (BUSL-11) | `references/limits-workflow.md` |
| Any upload, archive import, presigned URL or resumable upload (BUSL-08/09), including the IIS traversal-write-to-webroot chain | `references/file-upload.md` |
| A checkout, card form or payment-provider redirect (BUSL-10): integration/PCI framing, price, quantity and discount tampering | `references/payment-checkout.md` |
| Orders, tickets, credits, refunds, vouchers or benefits: payment recorded on the caller's word, unverified provider callbacks, client-supplied price/payer/tariff, forced state, free issue, kiosk PINs, eligibility; map the money and state transitions per module first | `references/payment-commerce-checklist.md` |

## Next steps

Business logic findings frequently combine with `web-authz` (IDOR/privilege issues enabling a workflow-skip) and `web-injection-other` (HTTP Parameter Pollution used to tamper quantities/prices; live ASP component abuse after an upload executes: `skill_ref('web-injection-other', 'classic-asp-com')`). Throttle and rate-limit bypass: `skill_ref('web-auth', 'credentials-lockout')`. `web-methodology` covers the overall WSTG framework and report structure.
