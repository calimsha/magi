# User-Gesture Hijacking, Overlay Variants and Browser-Boundary Leaks

Extends `framing-leaks.md`. Use when `X-Frame-Options`/`frame-ancestors` is present (framing defences do **not** stop most items below) or when the sensitive action is one click, one keypress or one pasted value away. All proofs run against **your own owned test account** and a **harmless action** (a profile-field toggle, a test "like"), hosted from a page you control; never aim a gesture trap at real users.

## 1. DoubleClickjacking (top-level window gesture swap)

- **What:** the attacker page opens a new window and asks for a double-click ("CAPTCHA"); between the first click's `mousedown` and the second click the attacker window changes/closes so the second click lands on the **top-level** target page (e.g. an OAuth "Allow" button, a one-click delete). The target is not framed, so `X-Frame-Options`/`frame-ancestors` and `SameSite=Lax` do not apply; a `Strict` cookie stays behind when your page opens the window. Defences: [OWASP Clickjacking Defense cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html), "Defending against DoubleClickjacking".
- **Signal:** sensitive state change reachable by one click on a page the user can be sent to (OAuth consent, "approve device", account-linking, "delete", payment confirm) and **no gesture-intent guard** (button enabled immediately, no delay, no second factor, no re-entry of a secret).
- **Proof:** against your own account, a lab page with two windows and a harmless action button; show the action fires after a scripted double-click sequence. Record browser versions.
- **Finding vs. fix:** the fix is on the target page (buttons disabled until a real mouse/keyboard gesture is observed on that page, confirm prompts, `window.opener` severing, hold-to-confirm), not framing headers.

## 2. Cross-Window Forgery (fragment-focus + keypress)

- **What:** browsers focus an element whose `id` matches the URL fragment; if the page is opened as `https://target/oauth/allow#allow-button` and the user presses Enter/Space (a held key on the attacker page), the keypress activates the focused button on the target. Anti-CSRF tokens and `SameSite=Lax` do not matter (a top-level navigation); a `Strict` cookie stays behind when your page opens the URL.
- **Signal:** sensitive button/link has a **stable, guessable `id`** (or `name`/anchor) and the action needs no further confirmation. Check: load `…#<id>`, press Enter, observe the action fire.
- **Proof:** on your test account and harmless action only, show that `#<id>` + Enter triggers it; do not automate key-hold delivery against other users.

## 3. SVG-filter and CSS overlay clickjacking

- **What:** CSS/SVG filters over a cross-origin iframe can recolour/transform pixels and build "a UI that looks like something else" while forwarding clicks, and can **read** rendered pixels/state of a framed page without JavaScript.
- **Test:** first answer "is it frameable at all" with the framing probe in `framing-leaks.md`; a non-frameable page is not exposed to this class. Frameable + sensitive content rendered in the frame (tokens, codes, one-time values) or a one-click action = report framing protection as missing with the specific exposed UI.

## 4. Browser-extension clickjacking (autofill/overlay UI)

Password-manager and wallet extensions inject overlay UI into the page's DOM; an attacker page that can style or position its own DOM (opacity-zero overlays, `popover`, moving the login form under the pointer) can trick a click on the extension UI into autofilling or approving. Test only with an extension you control on a test profile and a harmless fixture credential; the finding belongs to the page's DOM-control surface (injected markup/CSS) combined with the extension's behaviour, and vendors patch in the extension. Record extension name+version.

## 5. `window.name` and opener leaks

- `window.name` survives navigation of the same browsing context; a page that stores state in `window.name` (SSO redirects, legacy form-state, JS-framework hydration) can hand it to whichever origin the tab visits next. Modern browsers clear or partition `window.name` on some cross-site navigations; behaviour differs per browser/version, so test the exact browser. Look for: sensitive data written to `window.name`, `window.name` read into sinks (`eval(window.name)`, `innerHTML`) — the latter is a **DOM XSS source** with cross-origin delivery (the attacker page sets `window.name` then navigates to the target) → `skill_ref('web-client-side', 'xss-html-css')`.
- `window.opener` handling and `rel=noopener` defaults: `redirect-navigation.md`.

## 6. Localhost / private-network access from a web page (0.0.0.0 and PNA)

- **What:** a public page that sends a request to `0.0.0.0` (which Linux/macOS treat as the local host) can reach services that only filter on `127.0.0.1`/`localhost`; Private Network Access (PNA) mitigations differ by browser and version. Verify the behaviour in the browser you test with.
- **Signal:** the scope includes a locally-running service (desktop agent, dev server, local-API-key-less admin UI, MCP/LLM tool servers) that serves **unauthenticated state-changing or data-returning HTTP** and either lacks `Host`/`Origin` validation or accepts `no-cors` simple requests / `application/json` posted as `text/plain`.
- **Safe proof:** from a lab page, a `no-cors` request with a unique marker to the service's harmless read endpoint (version/health) and a marker in its own log; check `Host`/`Origin` validation (a request with `Host: attacker.example` should be rejected), DNS-rebinding exposure (`skill_ref('web-injection-ssrf', 'filter-bypass')` for the rebinding mechanics), and whether state-changing routes require a token or custom header that a cross-origin simple request cannot set.
- Remediation direction: bind to a loopback socket with auth, validate `Host`/`Origin`, require a non-simple header or token, rely on PNA preflights where supported.

## Completion

Per technique: the exact precondition tested (frameability, `id`-stable button, one-click action, localhost service), the browser+version, the harmless owned-account proof, and the negative control (a page with the guard — delayed enable, random `id`, frame-ancestors, token — blocks the same sequence).
