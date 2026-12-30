# XSS — Sanitizers and Mutation XSS

Applies when the app *allows* HTML (rich-text comments, markdown, email/preview rendering, WYSIWYG) and runs it through a sanitizer instead of encoding it. Output-encoding contexts are `context-payloads.md`; DOM-clobbering and client-side DOMPurify configuration detail is `skill_ref('web-client-side', 'xss-html-css')`.

## Step 1 — Identify the sanitizer, its version and its configuration

1. Client-side: grep the bundles for `DOMPurify`, `sanitizeHtml`, `sanitize-html`, `xss(`, `js-xss`, `bleach`, `Sanitizer`/`setHTML`, `ammonia`, `HtmlSanitizer`, `OWASP Java HTML Sanitizer`; DOMPurify exposes `DOMPurify.version` in the console.
2. Server-side: the stack's usual library (Python `bleach`/`nh3`, Ruby `sanitize`/Rails `sanitize`, PHP `HTMLPurifier`, Java OWASP sanitizer/Jsoup `Safelist`, .NET `HtmlSanitizer`). A framework hint or a verbose error often names it.
3. Configuration is the usual weakness, not the library: `ADD_TAGS`/`ADD_ATTR`/`ALLOWED_TAGS`/`ALLOW_DATA_ATTR`, `ALLOW_UNKNOWN_PROTOCOLS`, `ALLOWED_URI_REGEXP`, `FORBID_*`, `USE_PROFILES`, `SAFE_FOR_TEMPLATES`, `WHOLE_DOCUMENT`, `RETURN_DOM`, hooks (`afterSanitizeAttributes`), and allowing `<style>`, `<svg>`, `<math>`, `<form>`, `<iframe>`, `<noscript>` or `style` attributes.
4. Match the exact version to the library's published advisories (the GitHub security tab / OSV). A version below the fixed release of a published bypass is a hypothesis to *prove on the target*, not a finding; pin the component to `cve-research` (hand back as `component=<lib>@<ver>`).

## Step 2 — Probe what survives (inert probes first)

Send, one per request, and diff the output: `<b>x</b>`, `<a href="javascript:print()">x</a>`, `<img src=x onerror=print()>`, `<svg><g/onload=print()></svg>`, `<math><mi//xlink:href="data:x,<script>print()</script>">`, `<style>*{x:y}</style>`, `<form><input name=attributes>`, `<a href="HTTP://x">`, `<p title="</p><img src=x onerror=print()>">`. Record tags/attributes/URI schemes kept; the kept set decides which route below applies. If everything dangerous is removed by a sanitizer that uses the browser's own parser, and the output is parsed exactly once into the page, an up-to-date release is usually not the weakness — move to the *consumer* of the sanitized string (Step 4). A sanitizer with its own parser can differ from the browser on that one parse, and an element that clones content acts on one insert (both below).

## Step 3 — Mutation classes (why a "clean" string becomes executable)

mXSS needs one parser's output to be **re-parsed** differently by another (sanitizer DOM → serialized string → browser innerHTML/server template). Test for:

- **Namespace confusion (HTML ↔ SVG/MathML).** Foreign-content elements change how `<style>`, `<title>`, comments and raw-text are tokenised. Historic probe family: `<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=print()&gt;">` (a DOMPurify bypass shape, patched; a regression probe for forks and old pinned copies).
- **Nesting-depth and parser-limit behaviour.** HTML parsers re-nest `<form>` and formatting elements ("adoption agency"); sanitizers that count depth or track one `form` can be desynced by deeply nested or mis-nested `<form>`/`<table>`/`<a>` chains (the 2024 DOMPurify advisories are of this class; check the advisory list for your version).
- **Raw-text/RCDATA closers.** `<noscript>`, `<xmp>`, `<textarea>`, `<style>`, `<title>`, `<iframe>`, `<noembed>` swallow markup until their own closer; a sanitizer that parses with scripting disabled (`noscript` content parsed as markup) versus a browser with scripting enabled (content is text) disagree on what is an attribute value. Probe: `<noscript><p title="</noscript><img src=x onerror=print()>">`.
- **Round-trip mutation.** `innerHTML` read-after-write (`el.innerHTML = clean; other.innerHTML = el.innerHTML`), `outerHTML`, `template.innerHTML`, markdown → HTML → sanitizer → editor re-import all re-parse. Find a second assignment of the sanitized value in the JS.
- **Comment/CDATA/`<!` handling and attribute-name parsing** (`<a/b="c">`, backticks, `\x00`, entity-in-attribute-name, `<!--` inside attribute values) when the sanitizer is a regex/tokeniser rather than a real HTML parser (`sanitize-html`/`js-xss`-style libraries and hand-written filters).

Treat any bypass as proven only after the browser — not the sanitizer's output — executes the marker.

### A sanitizer that parses on its own

**Assumption:** the allow-list is applied to the tree the browser will build.
**Signal:** a server-side or non-DOM sanitizer that keeps comments, `<textarea>`, `<math>` or `<svg>`.
**Where:** OWASP Java, AntiSamy, mganss HtmlSanitizer, Loofah, hand-written; comments, profiles, mail, SVG uploads.
**Test** (your own field, one probe per request):
- `<textarea></textarea><p title="</textarea><img src=x onerror=print()>">x</p>`: fires when the output rewrites the empty element as `<textarea/>`, which a browser reads as an open tag.
- `<!-- ---!><img src=x onerror=print()> -->`: a browser ends the comment at `--!>`. Also `<!-- --[if IE]-!><img src=x onerror=print()> -->`, which becomes the first form when the sanitizer strips the conditional.
- `<a href="&#x10000000000000061;">x</a>`: output showing `a` means the decoder wraps a number the browser turns into U+FFFD, so scheme and name checks read another string. `&#xfffffffffffffffff;` may abort the scan with an error: see whether the app then shows the raw input.
- `<math><annotation-xml encoding="text&#x0f;html">` before the probe: try it in Safari, in case it reads it as `text/html` and switches to HTML parsing.

**Proof:** the marker runs in the app origin; diff the sanitizer's output against the DOM.
**Not it:** a WAF block; a surface that renders raw (Step 4); markup that survives but cannot run.
**Siblings:** SVG cleaners: an XHTML-namespace `<frame src="javascript:…">`, `<animateTransform attributeName="href" type="invalid" values="x;javascript:print()">` inside `<a>` (to try in Safari, with a click), `foreignObject` case mismatch; `<template for=x>` with a `<?marker name=x?>` target.

### What happens after the check

**Assumption:** what the sanitizer approved is what ends up live. Assigning the returned string to `innerHTML` is a second parse.
**Signal:** DOMPurify with `SAFE_FOR_TEMPLATES`, `IN_PLACE`, `CUSTOM_ELEMENT_HANDLING`, `setConfig()`, hooks that remove or move nodes, `PARSER_MEDIA_TYPE: 'application/xhtml+xml'`, shadow roots; output compiled by a template engine.
**Test** (local page with the target's version, config and hooks): braces kept apart in the first parse (nested `<form>`) become adjacent in the second; split braces also survive in the shadow root of a node sanitized in place or returned as DOM. Under `IN_PLACE`, a hook that removes a parent or sibling leaves that subtree unsanitized, and an image in it that was already loading fires its handler with no re-attachment. Allowed custom elements skip `afterSanitizeElements`; after `setConfig()`, an attribute a hook allows for one element stays allowed for all; the XHTML parser type skips the SMIL `attributeName=href` guard.
- templates: sanitize `<form><div>{</form><form>{7*7}</form>}`, set `d.innerHTML = out`, and look for `{{7*7}}` in `d.textContent`;
- hooks: in a live tree, put `<img src=x onerror="console.log('MARK')">` beside the node that makes the hook remove their parent, then sanitize in place and wait.

**Proof:** `MARK` in the console, or joined braces that the target's template engine compiles.
**Not it:** joined braces on a page with no template engine; an old version until the marker fires.

### An element that copies its content

**Assumption:** a `<script>` placed by `innerHTML` never runs, and reaching script takes `=`, spaces or a handler. `<selectedcontent>` clones the selected option's children, and a cloned SVG `<script>` runs on insertion.
**Signal:** a sink behind a character filter; a sanitizer that keeps `select`, `option`, `selectedcontent` and `svg`.
**Where:** `innerHTML`, `insertAdjacentHTML` or `document.write`.
**Test:** `<select><selectedcontent></selectedcontent><option><svg><script>alert(document.currentScript.closest('selectedcontent'))</script>`
**Proof:** the dialog names an element rather than `null`: the copy ran.
**Not it:** a plain `<svg><script>` or a cloned HTML-namespace script, neither of which runs. Engine-dependent: Chromium has fixed it; test Safari, and record the browser.
**Siblings:** other features that clone or move parsed nodes.

## Step 4 — The consumer after the sanitizer

- Framework sinks: `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `{@html}`, `bypassSecurityTrustHtml` — the sanitizer's guarantee ends at the sink's context (a sanitized HTML string dropped into a `<script>`, an attribute, an `href` or a template literal is a different context; `SAFE_FOR_TEMPLATES` exists because `{{ }}` in sanitized text still reaches Angular/Vue CSTI → `skill_ref('web-client-side', 'xss-html-css')`).
- Sanitizing **before** storage and decoding/concatenating **after** (e.g. sanitize markdown input, then unescape entities or append user suffix in the view).
- A different code path (mobile API, email renderer, PDF export, admin preview, notification) that skips the sanitizer: render the same stored value in every surface that shows it.
- Markdown renderers allowing raw HTML or `javascript:` links (`[x](javascript:print())`); check link-scheme allow-lists with mixed case, leading whitespace/control characters and entity-encoded schemes.
- Trusted Types (`require-trusted-types-for 'script'`) governs DOM sinks, not server-rendered HTML; see `csp.md`.

## Native browser Sanitizer API

`Element.setHTML()` / `Sanitizer` (where shipped) is safe-by-default but a `new Sanitizer({allowElements:[...], allowAttributes:{...}})` configuration, or `setHTMLUnsafe()`/`parseHTMLUnsafe()`, is not; `setHTMLUnsafe` and `Document.parseHTMLUnsafe` are plain unsafe sinks. Check current browser support before assuming the API is in use.

## Completion

Record: sanitizer, version, config deltas from the defaults, the shortest input that survives the sanitizer, the second parse that makes it executable, the browser/version that executed the marker, and a negative control (same input with the mutation element removed is neutralized). If no bypass is found, report the sanitizer/version/config tested and the probe families exhausted instead of "secure".
