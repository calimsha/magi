---
name: web-client-side
description: "Test browser-side DOM XSS, CORS, clickjacking, WebSockets, messaging, storage, navigation and client-side template injection. OWASP WSTG Client-Side testing (WSTG-CLNT-01–15) — DOM-based/self-DOM XSS, DOM Clobbering (id/name property overwrite, DOMPurify cid bypass), JS/HTML/CSS injection via DOM sinks, client-side open redirect + resource manipulation, Client-Side Path Traversal (CSPT, CSPT-to-XSS/CSRF), CORS misconfiguration (wildcard/reflected/null origin), clickjacking, XS-Leak cross-site info leakage (timing, frame counting, cache probing, xsinator oracles), WebSocket security (CSWSH), postMessage validation, browser storage inspection, XSSI, reverse tabnabbing, and client-side template injection (Angular/Vue/Alpine). Use when testing what runs and is stored entirely in the browser, distinct from server-rendered reflected/stored XSS."
cwe: [CWE-22, CWE-79, CWE-346, CWE-601, CWE-1021, CWE-1385]
---

# Web Client-Side — Client-Side Testing

Confirm scope before running anything active. Keep the devtools console open throughout.

## Using the references

| Area | Reference |
|---|---|
| `location` or page data reaching `innerHTML`/`eval`/`$()` (DOM-XSS, CLNT-01), a value kept in a cookie and rendered later, DOM clobbering (a filter's `attributes` too), JS/HTML/CSS injection (CLNT-02/03/05), `{{7*7}}` run in the browser (CSTI, CLNT-15), a paste into `contenteditable` | `references/xss-html-css.md` |
| A `next=`/`url=` parameter or a validated `Location` (CLNT-04), `target="_blank"` on a user's link (CLNT-14) | `references/redirect-navigation.md` |
| Your input picks the script, frame or fetch path (CLNT-06, CSPT) | `references/resource-path.md` |
| CORS that accepts your origin or `null` (CLNT-07), an `http://` origin or subdomain the HTTPS app trusts, user data in a script or JSONP (XSSI, CLNT-13), Flash (CLNT-08) | `references/cross-origin.md` |
| No `X-Frame-Options`/`frame-ancestors` (CLNT-09), a click to line up over a prefilled or two-step action, frames or timing that differ by victim state (XS-Leak) | `references/framing-leaks.md` |
| Framing headers present but a one-click/keypress action exists: DoubleClickjacking, `#id` + Enter, SVG-filter and extension overlays, `window.name`; a localhost service (desktop agent, dev or MCP server) a page can reach | `references/framing-advanced.md` |
| Only `<style>` or a `style` attribute lands, mail or rich text whose CSS renders, a CSPT that needs a gadget | `references/css-cspt-depth.md` |
| A WebSocket handshake on cookies alone, messages the client encodes or a filter that bans (CLNT-10), `postMessage` and a listener that reaches a sink (CLNT-11), tokens in `localStorage`, service workers (CLNT-12) | `references/messaging-storage.md` |

## Next steps

A CSP or Trusted Types policy that blocks a DOM sink: `skill_ref('web-xss', 'csp')` holds the per-directive bypass matrix and honest "blocked by CSP" reporting.

Most findings here escalate through `web-session` (steal tokens found in browser storage or via a hijacked WebSocket/postMessage channel) or combine with `web-authz`'s OAuth consent-page clickjacking test. Cross-check a clobbering or XS-Leak finding against `web-config`'s Content Security Policy section (WSTG-CONF-12). `web-methodology` covers the overall WSTG framework and report structure.

A page that copies a command to the clipboard (`navigator.clipboard.writeText`) beside key instructions, or asks for a device code: `skill_ref('phishing-methodology', 'identity-lures')`.
