---
name: web-xss
description: "Test reflected, stored and blind web XSS through context-aware payloads, filter bypasses and CSP evaluation. OWASP WSTG Cross-Site Scripting testing (WSTG-INPV-01, 02) — reflected XSS (input-vector enumeration, encoding-context analysis, filter/WAF bypass via case variation, non-recursive-filter double-injection, attribute-breakout, HTTP Parameter Pollution) and stored/second-order XSS (input-form enumeration, file-upload MIME confusion, blind XSS via out-of-band callback, BeEF hook injection for post-exploitation). Use when testing whether user input is reflected or persisted into a response without proper output encoding. DOM-based XSS is covered separately in web-client-side."
cwe: [CWE-79]
---

# Web XSS — Cross-Site Scripting Testing

Confirm scope before running anything active. DOM-based XSS (client-side sink/source analysis, no server round-trip) lives in `web-client-side` — this skill covers reflected and stored only. **Victim-affecting payloads are gated**: a canary proof in your own session is the default deliverable; hooking or operating against real users' browsers (BeEF-class post-exploitation, payloads left where staff will view them) needs an explicit `state-change` gate approval first — `references/stored.md`'s gate note has the split.

**Boundary — XSS vs. SSTI.** If a math probe like `{{7*7}}` comes back as `49`, the **server** evaluated it: `web-injection-ssti` (usually RCE). Sandboxed/gadget-less SSTI often *downgrades* to reflected XSS; confirm which sink you have before scoring impact.

## Using the references

| Class | Reference |
|---|---|
| Your value comes back in the same response (reflected, WSTG-INPV-01) | `references/reflected.md` |
| Your value is shown later, to another user, staff or a log viewer (stored, WSTG-INPV-02); blind-XSS operation; what a confirmed XSS may prove beyond a marker (action as the victim, saved password) | `references/stored.md` |
| The landing context is known (attribute/JS/URL/RCDATA/SVG/MathML, JSON, `select`, a header); a filter refuses known tags but lets others (a made-up one too) or some events through; handlers are allowed but the call or its parentheses are rejected; a page served as ISO-2022-JP or whose charset you can set | `references/context-payloads.md` |
| App allows HTML and sanitizes it (DOMPurify/bleach/etc.): fingerprint, config weaknesses, mXSS mutation classes, hooks, post-sanitizer consumers; an `innerHTML` sink behind a character filter | `references/sanitizers-mxss.md` |
| A CSP or Trusted Types policy blocks execution, the policy header echoes your input, or HTML lands on a page with a form or where someone types credentials (scriptless theft through forms): per-directive bypass matrix, nonce/strict-dynamic, JSONP/CDN gadgets, honest "blocked by CSP" reporting | `references/csp.md` |

## Next steps

A confirmed XSS chains directly into `web-session` (steal the session cookie / forge a CSRF-triggering request from the hooked context) and `web-client-side` (clickjacking or DOM-based sinks reachable from the same injection point). DOM-based and client-side-template XSS and CSP reached from a DOM sink use `skill_ref('web-client-side', 'xss-html-css')` together with `references/csp.md`. WSTG overall framework and report structure: `web-methodology`.
